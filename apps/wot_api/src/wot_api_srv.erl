%%%-------------------------------------------------------------------
%%% @doc §7 and §14.1 request dispatcher, fail-closed audit gate,
%%% `wot_grant` & protected-path enforcement, multi-frame `bao_chunk`
%%% streaming bridge, and `wot_events` emitter (`wot_api_srv`,
%%% §§5.1, 7, 9.1–9.2, 14.1, 15, 21.1–21.2).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_api_srv).
-behaviour(gen_server).

-include_lib("kernel/include/file.hrl").
-include_lib("kernel/include/logger.hrl").

-export([
    start_link/0,
    start_link/1,
    ensure_started/0,
    stop/0,
    dispatch/4,
    dispatch_stream/5,
    handle_wire_request/5,
    expected_followup_frames/1,
    error_to_wire/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(TAB_WS, wot_api_workspaces).
-define(WIRE_VERSION, 1).
-define(MAX_INLINE_COMMIT_PAYLOAD, 1048576). %% 1 MiB single-frame stream chunk cap
-define(DEFAULT_READ_SOCK_POOL_SIZE, 4).

-record(state, {
    opts :: map(),
    read_sock_path = undefined :: string() | undefined,
    read_pool = [] :: [gen_tcp:socket()]
}).

%%--------------------------------------------------------------------
%% Lifecycle API
%%--------------------------------------------------------------------

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link(#{}).

-spec start_link(map()) -> {ok, pid()} | {error, term()}.
start_link(Opts) when is_map(Opts) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Opts, []).

-spec ensure_started() -> {ok, pid()}.
ensure_started() ->
    case whereis(?MODULE) of
        Pid when is_pid(Pid) ->
            {ok, Pid};
        undefined ->
            case gen_server:start({local, ?MODULE}, ?MODULE, #{}, []) of
                {ok, Pid} -> {ok, Pid};
                {error, {already_started, Pid}} -> {ok, Pid}
            end
    end.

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

%%--------------------------------------------------------------------
%% Dispatch API
%%--------------------------------------------------------------------

%% @doc Dispatch an API operation (`Method`) with `Args` and optional binary `Payload`.
%% Enforces fail-closed `wot_audit:check_writable/0` on all mutations,
%% `wot_grant:check_call/3` and protected-path write blocks on agent sessions,
%% and routes cleanly to `wot_core`, `wot_auth`, and `wot_events`.
-spec dispatch(term(), atom() | binary() | string(), map(), binary()) ->
    {ok, term()} | {ok, term(), binary() | [{map(), binary()}]} | {error, term()}.
dispatch(CallerCtx, Method, Args, Payload) when is_map(Args), is_binary(Payload) ->
    dispatch_stream(CallerCtx, Method, Args, Payload, []).

-spec dispatch_stream(
    term(),
    atom() | binary() | string(),
    map(),
    binary(),
    [{map(), binary()}]
) ->
    {ok, term()} | {ok, term(), binary() | [{map(), binary()}]} | {error, term()}.
dispatch_stream(Caller0, Method0, Args0, Payload, ExtraInFrames)
  when is_map(Args0), is_binary(Payload), is_list(ExtraInFrames) ->
    {ok, _} = ensure_started(),
    Method = normalize_method(Method0),
    Args = normalize_json_keys(Args0),
    case Method of
        <<"api_call">> ->
            {error, {grant_denied, <<"raw `api_call` is forbidden">>}};
        <<"auth_challenge">> ->
            dispatch_preauth_challenge(Caller0, Args);
        <<"auth_verify">> ->
            dispatch_preauth_verify(Caller0, Args);
        <<"web_login_redeem">> ->
            dispatch_preauth_web_redeem(Caller0, Args);
        <<"webauthn_cred_get">> ->
            dispatch_gateway_webauthn(Caller0, fun() ->
                wot_auth:webauthn_cred_get(maps:get(<<"cred_id_sha256">>, Args, <<>>))
            end);
        <<"webauthn_cred_update_sign_count">> ->
            dispatch_gateway_webauthn(Caller0, fun() ->
                wot_auth:webauthn_cred_update_sign_count(
                    maps:get(<<"cred_id_sha256">>, Args, <<>>),
                    maps:get(<<"sign_count">>, Args, 0),
                    maps:get(<<"backup_state">>, Args, false) =:= true
                )
            end);
        <<"webauthn_session_mint">> ->
            dispatch_gateway_webauthn(Caller0, fun() ->
                wot_auth:webauthn_session_mint(
                    maps:get(<<"cred_id_sha256">>, Args, <<>>),
                    maps:get(<<"hw_flags">>, Args, 0),
                    maps:get(<<"action_note">>, Args, undefined)
                )
            end);
        <<"webauthn_cred_revoke">> when is_map(Caller0), map_get(principal_kind, Caller0) =:= web_gateway ->
            dispatch_gateway_webauthn(Caller0, fun() ->
                wot_auth:webauthn_cred_revoke_gateway(
                    maps:get(<<"cred_id_sha256">>, Args, <<>>),
                    maps:get(<<"reason">>, Args, <<"sign_count_rollback">>)
                )
            end);
        _ ->
            case authenticate_caller(Caller0) of
                {error, _} = AuthErr ->
                    AuthErr;
                {ok, CallerCtx0} ->
                    CallerCtx = maybe_attach_action_digest(Caller0, Args, CallerCtx0),
                    dispatch_authenticated(CallerCtx, Method, Args, Payload, ExtraInFrames)
            end
    end.

%% @doc Process a decoded §21.1 wire request frame `{ "v": 1, "req_id": ..., "op": ..., "token"?: ... }`
%% over `Transport :: tls | unix`, returning `ReplyFrames :: [{JsonMap, RawPayload}]`.
-spec handle_wire_request(
    map() | undefined,
    tls | unix,
    map(),
    binary(),
    [{map(), binary()}]
) -> [{map(), binary()}].
handle_wire_request(ConnCaller, Transport, HeaderMap, RawPayload, ExtraInFrames) ->
    ReqId = to_bin(maps:get(<<"req_id">>, HeaderMap, <<>>)),
    case maps:get(<<"v">>, HeaderMap, undefined) of
        ?WIRE_VERSION ->
            case maps:get(<<"op">>, HeaderMap, undefined) of
                OpBin when is_binary(OpBin), byte_size(OpBin) > 0 ->
                    case normalize_method(OpBin) of
                        <<"api_call">> ->
                            [wire_err_frame(ReqId, {grant_denied, <<"external `api_call` is forbidden; send typed top-level ops">>})];
                        NormOp ->
                            Args = extract_wire_args(NormOp, HeaderMap),
                            case resolve_wire_caller(ConnCaller, Transport, NormOp, HeaderMap) of
                                {error, ErrReason} ->
                                    [wire_err_frame(ReqId, ErrReason)];
                                {ok, EffectiveCaller0} ->
                                    EffectiveCaller = maybe_attach_wire_meta(HeaderMap, Args, EffectiveCaller0),
                                    format_wire_reply(
                                        ReqId,
                                        dispatch_stream(EffectiveCaller, NormOp, Args, RawPayload, ExtraInFrames)
                                    )
                            end
                    end;
                _ ->
                    [wire_err_frame(ReqId, {path_invalid, <<"missing or invalid `op` field">>})]
            end;
        OtherV ->
            Msg = iolist_to_binary(io_lib:format("unsupported wire protocol version: ~p", [OtherV])),
            [wire_err_frame(ReqId, {path_invalid, Msg})]
    end.

%% @doc Determine how many immediate follow-up `bao_chunk` frames a multi-frame
%% client request (`commit`) declares in its initial control header.
-spec expected_followup_frames(map()) -> non_neg_integer().
expected_followup_frames(HeaderMap) when is_map(HeaderMap) ->
    case maps:get(<<"stream_chunks">>, HeaderMap, maps:get(<<"bao_chunks">>, HeaderMap, 0)) of
        N when is_integer(N), N > 0 -> N;
        _ ->
            Args = maps:get(<<"args">>, HeaderMap, #{}),
            case is_map(Args) of
                true ->
                    case maps:get(<<"stream_chunks">>, Args, maps:get(<<"bao_chunks">>, Args, 0)) of
                        M when is_integer(M), M > 0 -> M;
                        _ -> 0
                    end;
                false ->
                    0
            end
    end.

%% @doc Convert any internal Erlang error reason into canonical §21.2 `{CodeBin, MsgBin}`.
-spec error_to_wire(term()) -> {binary(), binary()}.
error_to_wire({error, Inner}) ->
    error_to_wire(Inner);
error_to_wire(#{<<"code">> := Code, <<"msg">> := Msg}) ->
    {normalize_wire_code(Code), to_bin(Msg)};
error_to_wire({CodeAtom, #{<<"code">> := Code, <<"msg">> := Msg}}) when is_atom(CodeAtom) ->
    {normalize_wire_code(Code), to_bin(Msg)};
error_to_wire({CodeAtom, Msg}) when is_atom(CodeAtom), (is_binary(Msg) orelse is_list(Msg)) ->
    {normalize_wire_code(CodeAtom), to_bin(Msg)};
error_to_wire(audit_failed) ->
    {<<"enospc">>, <<"audit log directory is not writable (fail-closed); fix audit_dir permissions/space">>};
error_to_wire(Atom) when is_atom(Atom) ->
    Code = normalize_wire_code(Atom),
    {Code, default_error_msg(Code)};
error_to_wire(Other) ->
    ?LOG_WARNING(#{event => internal_error_redacted, error_term => Other}),
    {<<"brain_unreachable">>, <<"internal error; see server logs">>}.

%%--------------------------------------------------------------------
%% gen_server Callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    ensure_ws_table(),
    {ok, #state{opts = Opts}}.

handle_call({ws_put, WsId, Rec}, _From, State) ->
    ets:insert(?TAB_WS, {WsId, Rec}),
    {reply, ok, State};
handle_call({ws_delete, WsId}, _From, State) ->
    ets:delete(?TAB_WS, WsId),
    {reply, ok, State};
handle_call({checkout_read_sock, SockPath}, {CallerPid, _}, State) ->
    case State#state.read_sock_path of
        SockPath ->
            {Reply, Pool1} = pop_live_read_sock(State#state.read_pool, CallerPid),
            {reply, Reply, State#state{read_pool = Pool1}};
        _Other ->
            close_read_pool(State#state.read_pool),
            {reply, empty, State#state{read_sock_path = SockPath, read_pool = []}}
    end;
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast({checkin_read_sock, SockPath, Sock}, State) ->
    PoolCap = max(1, application:get_env(wot_api, read_sock_pool_size, ?DEFAULT_READ_SOCK_POOL_SIZE)),
    case wot_port:read_sock_path() of
        SockPath ->
            case State#state.read_sock_path of
                SockPath when length(State#state.read_pool) < PoolCap ->
                    {noreply, State#state{read_pool = [Sock | State#state.read_pool]}};
                SockPath ->
                    _ = gen_tcp:close(Sock),
                    {noreply, State};
                _Other ->
                    close_read_pool(State#state.read_pool),
                    {noreply, State#state{read_sock_path = SockPath, read_pool = [Sock]}}
            end;
        _DifferentOrUndefined ->
            _ = gen_tcp:close(Sock),
            {noreply, State}
    end;
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    close_read_pool(State#state.read_pool),
    ok.

-spec pop_live_read_sock([gen_tcp:socket()], pid()) ->
    {{ok, gen_tcp:socket()} | empty, [gen_tcp:socket()]}.
pop_live_read_sock([], _CallerPid) ->
    {empty, []};
pop_live_read_sock([Sock | Rest], CallerPid) ->
    case gen_tcp:controlling_process(Sock, CallerPid) of
        ok ->
            {{ok, Sock}, Rest};
        {error, _} ->
            _ = gen_tcp:close(Sock),
            pop_live_read_sock(Rest, CallerPid)
    end.

-spec close_read_pool([gen_tcp:socket()]) -> ok.
close_read_pool(Pool) ->
    lists:foreach(fun(S) -> _ = gen_tcp:close(S) end, Pool),
    ok.

ensure_ws_table() ->
    case ets:whereis(?TAB_WS) of
        undefined ->
            _ = ets:new(?TAB_WS, [named_table, protected, set, {read_concurrency, true}]),
            ok;
        _ ->
            ok
    end.

%%--------------------------------------------------------------------
%% Authentication & Pre-Dispatch Guards
%%--------------------------------------------------------------------

dispatch_preauth_challenge(Caller, Args) ->
    case is_agent_caller(Caller) orelse (wot_auth:check_no_agent_token(Caller) =/= ok) of
        true ->
            {error, user_session_required};
        false ->
            UserId = maps:get(<<"user_id">>, Args, <<>>),
            PubKey = maps:get(<<"pubkey">>, Args, <<>>),
            wot_auth:auth_challenge(UserId, PubKey)
    end.

dispatch_preauth_verify(Caller, Args) ->
    case is_agent_caller(Caller) orelse (wot_auth:check_no_agent_token(Caller) =/= ok) of
        true ->
            {error, user_session_required};
        false ->
            Cid = maps:get(<<"challenge_id">>, Args, <<>>),
            PubKey = maps:get(<<"pubkey">>, Args, <<>>),
            Sig = maps:get(<<"sig_b64">>, Args, maps:get(<<"sig">>, Args, <<>>)),
            wot_auth:auth_verify(Cid, PubKey, Sig)
    end.

dispatch_preauth_web_redeem(Caller, Args) ->
    case is_agent_caller(Caller) orelse (wot_auth:check_no_agent_token(Caller) =/= ok) of
        true ->
            {error, user_session_required};
        false ->
            Code = maps:get(<<"code">>, Args, <<>>),
            wot_auth:redeem_web_login_code(Code)
    end.

dispatch_gateway_webauthn(#{principal_kind := web_gateway}, Fun) ->
    Fun();
dispatch_gateway_webauthn(#{principal_kind := machine}, Fun) ->
    Fun();
dispatch_gateway_webauthn(_, _) ->
    {error, unauthenticated}.

authenticate_caller(undefined) ->
    {error, unauthenticated};
authenticate_caller(unauthenticated) ->
    {error, unauthenticated};
authenticate_caller(Token) when is_binary(Token); is_list(Token) ->
    wot_auth:authenticate_token(Token);
authenticate_caller(#{principal_kind := machine, machine_id := Mid} = Ctx) ->
    case wot_auth:get_machine(Mid) of
        {ok, #{<<"revoked">> := true}} -> {error, unauthenticated};
        {ok, #{<<"capabilities">> := Caps}} -> {ok, Ctx#{capabilities => Caps}};
        {error, not_found} -> {error, unauthenticated}
    end;
authenticate_caller(#{principal_kind := _Kind} = Ctx) ->
    case maps:get(token, Ctx, undefined) of
        Tok when is_binary(Tok) ->
            wot_auth:authenticate_token(Tok);
        _ ->
            verify_live_ctx(Ctx)
    end;
authenticate_caller(_) ->
    {error, unauthenticated}.

verify_live_ctx(Ctx) ->
    NowNs = erlang:system_time(nanosecond),
    case maps:get(revoked, Ctx, false) orelse NowNs >= maps:get(expires_ns, Ctx, NowNs + 1000000000) of
        true ->
            {error, unauthenticated};
        false ->
            case maps:get(user_id, Ctx, undefined) of
                undefined ->
                    {error, unauthenticated};
                Uid ->
                    case wot_auth:get_user(Uid) of
                        {ok, #{<<"disabled">> := true}} ->
                            {error, unauthenticated};
                        {ok, #{<<"login_key_fps">> := ActiveFps}} ->
                            IsTokensFile = maps:get(source, Ctx, undefined) =:= tokens_file,
                            AuthMethod = maps:get(auth_method_u8, Ctx, 0),
                            case maps:get(login_key_fp, Ctx, <<0:256>>) of
                                <<0:256>> when IsTokensFile ->
                                    {ok, Ctx};
                                <<0:256>> ->
                                    {error, unauthenticated};
                                Fp when is_binary(Fp), byte_size(Fp) =:= 32, AuthMethod =:= 1 ->
                                    case wot_auth:webauthn_cred_active(Uid, Fp) of
                                        true -> {ok, Ctx};
                                        false -> {error, unauthenticated}
                                    end;
                                Fp when is_binary(Fp), byte_size(Fp) =:= 32 ->
                                    HexFp = string:lowercase(binary:encode_hex(Fp)),
                                    case lists:member(HexFp, ActiveFps) of
                                        true -> {ok, Ctx};
                                        false -> {error, unauthenticated}
                                    end;
                                _ ->
                                    {error, unauthenticated}
                            end;
                        {error, not_found} ->
                            {error, unauthenticated}
                    end
            end
    end.

dispatch_authenticated(CallerCtx, Method, Args, Payload, ExtraInFrames) ->
    case validate_args_repo_id(Args) of
        {error, _} = RepoErr ->
            RepoErr;
        ok ->
            case validate_args_api_paths(Method, Args) of
                {error, _} = PathErr ->
                    PathErr;
                ok ->
                    Mutating = wot_grant:is_mutating_method(Method),
                    %% 1. Fail-closed audit check BEFORE any mutating operation (§15).
                    case (not Mutating) orelse (wot_audit:check_writable() =:= ok) of
                        false ->
                            {error, audit_failed};
                        true ->
                            %% 2. Enforce caller ACLs, machine-only gates, delegation grants, and protected paths.
                            case check_caller_authorization(CallerCtx, Method, Args, Mutating) of
                                {error, _} = AuthzErr ->
                                    AuthzErr;
                                ok ->
                                    %% 3. Audit sensitive reads (paths covered by explicit `acls.toml` rules, §15).
                                    case maybe_audit_sensitive_read(CallerCtx, Method, Args) of
                                        {error, _} = AuditErr ->
                                            AuditErr;
                                        ok ->
                                            route_operation(CallerCtx, Method, Args, Payload, ExtraInFrames)
                                    end
                            end
                    end
            end
    end.

validate_args_repo_id(Args) ->
    case maps:find(<<"repo">>, Args) of
        error -> ok;
        {ok, RepoVal} -> wot_ref:validate_repo_id(RepoVal)
    end.

check_caller_authorization(CallerCtx, <<"auth_me">>, _Args, _Mutating) ->
    case maps:get(principal_kind, CallerCtx, undefined) of
        machine -> {error, user_session_required};
        _ -> ok
    end;
check_caller_authorization(CallerCtx, Method, Args, Mutating) ->
    case is_agent_caller(CallerCtx) of
        true ->
            case is_owner_action_op(Method) of
                true ->
                    {error, user_session_required};
                false ->
                    case is_machine_only_op(Method) of
                        true ->
                            {error, capability_missing};
                        false ->
                            case maps:find(grant, CallerCtx) of
                                {ok, Grant} when is_map(Grant) ->
                                    ArgsForGrant = maybe_enrich_thread_kind_for_grant(Method, Args),
                                    case wot_grant:check_call(Grant, Method, ArgsForGrant) of
                                        {error, _} = Err ->
                                            Err;
                                        ok ->
                                            case Mutating andalso touches_any_protected_path(Method, Args) of
                                                true -> {error, grant_denied};
                                                false -> check_repo_acls_for_caller(CallerCtx, Method, Args, Mutating)
                                            end
                                    end;
                                _ ->
                                    {error, grant_denied}
                            end
                    end
            end;
        false ->
            case maps:get(principal_kind, CallerCtx, undefined) of
                user ->
                    case is_machine_only_op(Method) of
                        true -> {error, capability_missing};
                        false -> check_repo_acls_for_caller(CallerCtx, Method, Args, Mutating)
                    end;
                machine ->
                    check_machine_capability_for_op(CallerCtx, Method);
                _ ->
                    {error, unauthenticated}
            end
    end.

is_agent_caller(#{principal_kind := agent_session}) ->
    true;
is_agent_caller(#{source := tokens_file}) ->
    true;
is_agent_caller(#{via := Via}) when is_list(Via) ->
    lists:any(
        fun
            ({agent_session, _}) -> true;
            (#{<<"kind">> := <<"AgentSession">>}) -> true;
            (_) -> false
        end,
        Via
    );
is_agent_caller(_) ->
    false.

%% §5.1 / §24.2: Every owner action from an agent session or `tokens_file` must fail with `user_session_required`.
is_owner_action_op(<<"approve">>) -> true;
is_owner_action_op(<<"user_add">>) -> true;
is_owner_action_op(<<"user_set_login_key">>) -> true;
is_owner_action_op(<<"user_disable">>) -> true;
is_owner_action_op(<<"machine_pair">>) -> true;
is_owner_action_op(<<"machine_revoke">>) -> true;
is_owner_action_op(<<"machine_list">>) -> true;
is_owner_action_op(<<"reload_acls">>) -> true;
is_owner_action_op(<<"purge">>) -> true;
is_owner_action_op(<<"purge_blob">>) -> true;
is_owner_action_op(<<"attachment_purge">>) -> true;
is_owner_action_op(<<"attachment_s3_purge">>) -> true;
is_owner_action_op(<<"attachment_s3_purge_outbox_list">>) -> true;
is_owner_action_op(<<"attachment_s3_purge_outbox_ack">>) -> true;
is_owner_action_op(<<"attachment_s3_list_deks">>) -> true;
is_owner_action_op(<<"attachment_s3_rewrap">>) -> true;
is_owner_action_op(<<"attachment_s3_reap_orphans">>) -> true;
is_owner_action_op(<<"gc_sweep">>) -> true;
is_owner_action_op(<<"store_verify">>) -> true;
is_owner_action_op(<<"verify">>) -> true;
is_owner_action_op(<<"release_cherry_pick">>) -> true;
is_owner_action_op(<<"flaky_clear">>) -> true;
is_owner_action_op(<<"set_push_policy">>) -> true;
is_owner_action_op(<<"git_import">>) -> true;
is_owner_action_op(<<"git_export">>) -> true;
is_owner_action_op(<<"notify_direct_push">>) -> true;
is_owner_action_op(_) -> false.

%% §5.1 / §21.1: Machine-only RPCs (`machine_hello`, `fetch_obj`, `get_obj_*`, `ws_*`,
%% `exec_run`, `disk_stat`, `evict_cache`, `action_cache_*`) are refused for all non-machine callers.
is_machine_only_op(<<"machine_hello">>) -> true;
is_machine_only_op(<<"fetch_obj">>) -> true;
is_machine_only_op(<<"get_obj_start">>) -> true;
is_machine_only_op(<<"get_obj_chunk">>) -> true;
is_machine_only_op(<<"get_obj_end">>) -> true;
is_machine_only_op(<<"ws_", _/binary>>) -> true;
is_machine_only_op(<<"disk_stat">>) -> true;
is_machine_only_op(<<"evict_cache">>) -> true;
is_machine_only_op(<<"exec_run">>) -> true;
is_machine_only_op(<<"action_cache_lookup">>) -> true;
is_machine_only_op(<<"action_cache_store">>) -> true;
is_machine_only_op(<<"sccache_get">>) -> true;
is_machine_only_op(_) -> false.

check_machine_capability_for_op(MachineCtx, Method) ->
    Caps = [to_bin(C) || C <- maps:get(capabilities, MachineCtx, [])],
    HasHost = lists:member(<<"host">>, Caps),
    HasSign = lists:member(<<"sign_results">>, Caps),
    case Method of
        M when M =:= <<"exec_run">>; M =:= <<"action_cache_store">> ->
            case HasSign of
                true -> ok;
                false -> {error, capability_missing}
            end;
        M when M =:= <<"machine_hello">>;
               M =:= <<"fetch_obj">>;
               M =:= <<"get_obj_start">>;
               M =:= <<"get_obj_chunk">>;
               M =:= <<"get_obj_end">>;
               M =:= <<"ws_open">>;
               M =:= <<"ws_snapshot">>;
               M =:= <<"ws_usage">>;
               M =:= <<"ws_sleep">>;
               M =:= <<"ws_wake">>;
               M =:= <<"ws_sync">>;
               M =:= <<"ws_close">>;
               M =:= <<"disk_stat">>;
               M =:= <<"evict_cache">>;
               M =:= <<"sccache_get">>;
               M =:= <<"action_cache_lookup">> ->
            case HasHost orelse HasSign of
                true -> ok;
                false -> {error, capability_missing}
            end;
        _ ->
            {error, user_session_required}
    end.

touches_any_protected_path(Method, Args) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ServerProtected = wot_auth:repo_protected_paths(Repo),
    Paths = extract_touched_paths(Method, Args),
    lists:any(fun(P) -> wot_grant:is_protected_path(P, ServerProtected) end, Paths).

extract_touched_paths(<<"commit">>, Args) ->
    Edits = to_list_safe(maps:get(<<"edits">>, Args, [])),
    lists:flatmap(
        fun
            (E) when is_map(E) ->
                [to_bin(P)
                 || K <- [<<"path">>, <<"old_path">>, <<"new_path">>],
                    P <- [maps:get(K, E, undefined)],
                    P =/= undefined];
            (_) ->
                []
        end,
        Edits
    );
extract_touched_paths(<<"resolve_conflict">>, Args) ->
    case maps:get(<<"path">>, Args, undefined) of
        undefined -> [];
        P -> [to_bin(P)]
    end;
extract_touched_paths(<<"split_change">>, Args) ->
    Items = to_list_safe(maps:get(<<"paths_or_hunks">>, Args, maps:get(<<"paths">>, Args, []))),
    lists:flatmap(
        fun
            (B) when is_binary(B) -> [B];
            (M) when is_map(M) ->
                case maps:get(<<"path">>, M, undefined) of
                    undefined -> [];
                    P -> [to_bin(P)]
                end;
            (_) -> []
        end,
        Items
    );
extract_touched_paths(<<"list">>, Args) ->
    DirList = case maps:get(<<"dir">>, Args, maps:get(<<"path">>, Args, undefined)) of
        undefined -> [];
        null -> [];
        <<>> -> [];
        D -> [to_bin(D)]
    end,
    DirList ++ extract_paths_list_field(Args);
extract_touched_paths(_Method, Args) ->
    Single = case maps:get(<<"path">>, Args, maps:get(<<"dir">>, Args, undefined)) of
        undefined -> [];
        null -> [];
        <<>> -> [];
        P -> [to_bin(P)]
    end,
    Single ++ extract_paths_list_field(Args).

extract_paths_list_field(Args) ->
    case maps:get(<<"paths">>, Args, undefined) of
        Ps when is_list(Ps) ->
            [to_bin(P) || P <- Ps, P =/= undefined, P =/= null, to_bin(P) =/= <<>>];
        _ ->
            []
    end.

check_repo_acls_for_caller(CallerCtx, Method, Args, Mutating) ->
    case {maps:get(<<"repo">>, Args, undefined), maps:get(user_id, CallerCtx, undefined)} of
        {_Repo, <<"@brain">>} ->
            ok;
        {Repo, UserId} when is_binary(Repo), Repo =/= <<>>, is_binary(UserId) ->
            case wot_auth:has_repo_access(Repo, UserId) of
                false ->
                    {error, acl_denied};
                true ->
                    Paths = extract_touched_paths(Method, Args),
                    ForgeReadCheck = is_forge_method_srv(Method),
                    FilterGlobCheck = (not Mutating) andalso is_filter_glob_method_srv(Method),
                    Violated = lists:any(
                        fun(P) ->
                            case Mutating andalso not ForgeReadCheck of
                                true ->
                                    not wot_auth:check_acl_write(Repo, UserId, P);
                                false ->
                                    case FilterGlobCheck andalso has_glob_meta_srv(P) of
                                        true ->
                                            not can_caller_read_acl_glob(Repo, UserId, P);
                                        false ->
                                            not wot_auth:check_acl_read(Repo, UserId, P)
                                    end
                            end
                        end,
                        Paths
                    ),
                    case Violated of
                        true -> {error, acl_denied};
                        false -> ok
                    end
            end;
        _ ->
            ok
    end.

maybe_audit_sensitive_read(CallerCtx, Method, Args)
  when Method =:= <<"read">>; Method =:= <<"blame">>; Method =:= <<"stat">> ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Path = maps:get(<<"path">>, Args, <<>>),
    case Repo =/= <<>> andalso Path =/= <<>> andalso is_sensitive_path(Repo, Path) of
        true ->
            wot_audit:log_event(
                <<"sensitive_read">>,
                wot_auth:principal_string(CallerCtx),
                Repo,
                #{<<"method">> => Method, <<"path">> => Path}
            );
        false ->
            ok
    end;
maybe_audit_sensitive_read(_, _, _) ->
    ok.

is_sensitive_path(Repo, Path) ->
    %% If an unknown user would be denied reading `Path` by `acls.toml`, `Path` is ACL-restricted.
    not wot_auth:check_acl_read(Repo, <<"__unlisted_audit_probe__">>, Path).

%%--------------------------------------------------------------------
%% Operation Routing
%%--------------------------------------------------------------------

route_operation(CallerCtx, <<"session_delegate">>, Args, _Payload, _Extra) ->
    GrantInput = maps:get(<<"grant_cbor">>, Args, maps:get(<<"grant">>, Args, #{})),
    TtlSecs = maps:get(<<"ttl_secs">>, Args, 3600),
    wot_auth:session_delegate(CallerCtx, GrantInput, TtlSecs);

route_operation(CallerCtx, <<"web_login_mint">>, _Args, _Payload, _Extra) ->
    wot_auth:mint_web_login_code(CallerCtx);

route_operation(CallerCtx, <<"web_logout">>, _Args, _Payload, _Extra) ->
    ok = wot_auth:revoke_session(CallerCtx),
    {ok, #{<<"ok">> => true}};

route_operation(CallerCtx, <<"web_logout_all">>, _Args, _Payload, _Extra) ->
    case wot_auth:revoke_all_user_sessions(CallerCtx) of
        ok -> {ok, #{<<"ok">> => true}};
        {error, _} = Err -> Err
    end;

route_operation(CallerCtx, <<"webauthn_cred_put">>, Args, _Payload, _Extra) ->
    wot_auth:webauthn_cred_put(CallerCtx, Args);

route_operation(CallerCtx, <<"webauthn_cred_list">>, _Args, _Payload, _Extra) ->
    wot_auth:webauthn_cred_list(CallerCtx);

route_operation(CallerCtx, <<"webauthn_cred_revoke">>, Args, _Payload, _Extra) ->
    wot_auth:webauthn_cred_revoke(CallerCtx, maps:get(<<"cred_id_sha256">>, Args, <<>>));

route_operation(CallerCtx, <<"webauthn_stepup_record">>, Args, _Payload, _Extra) ->
    wot_auth:webauthn_stepup_record(
        CallerCtx,
        maps:get(<<"hw_flags">>, Args, 0),
        maps:get(<<"action_digest">>, Args, <<>>)
    );

route_operation(CallerCtx, <<"auth_me">>, _Args, _Payload, _Extra) ->
    wot_auth:auth_me(CallerCtx);

route_operation(CallerCtx, <<"events_since">>, Args, _Payload, _Extra) ->
    AfterSeq = max(0, maps:get(<<"after_seq">>, Args, maps:get(<<"last_event_id">>, Args, 0))),
    Repo = maps:get(<<"repo">>, Args, undefined),
    Limit = maps:get(<<"limit">>, Args, 256),
    {ok, Events, HeadSeq, ResyncReq} = wot_events:events_since(AfterSeq, #{
        caller_ctx => CallerCtx,
        repo => Repo,
        limit => Limit
    }),
    {ok, #{
        <<"events">> => Events,
        <<"head_seq">> => HeadSeq,
        <<"resync_required">> => ResyncReq
    }};

route_operation(CallerCtx, <<"user_add">>, Args, _Payload, _Extra) ->
    UserId = maps:get(<<"user_id">>, Args, <<>>),
    DisplayName = maps:get(<<"display_name">>, Args, UserId),
    Email = maps:get(<<"email">>, Args, <<>>),
    LoginKey = maps:get(<<"login_key">>, Args, <<>>),
    wot_auth:user_add(CallerCtx, UserId, DisplayName, Email, LoginKey);

route_operation(CallerCtx, <<"user_set_login_key">>, Args, _Payload, _Extra) ->
    UserId = maps:get(<<"user_id">>, Args, <<>>),
    LoginKey = maps:get(<<"login_key">>, Args, <<>>),
    wot_auth:user_set_login_key(CallerCtx, UserId, LoginKey);

route_operation(CallerCtx, <<"user_disable">>, Args, _Payload, _Extra) ->
    UserId = maps:get(<<"user_id">>, Args, <<>>),
    wot_auth:user_disable(CallerCtx, UserId);

route_operation(CallerCtx, <<"machine_pair">>, Args, _Payload, _Extra) ->
    Mid = maps:get(<<"machine_id">>, Args, <<>>),
    PubKey = maps:get(<<"device_pubkey">>, Args, <<>>),
    Caps = maps:get(<<"capabilities">>, Args, []),
    wot_auth:machine_pair(CallerCtx, Mid, PubKey, Caps);

route_operation(CallerCtx, <<"machine_revoke">>, Args, _Payload, _Extra) ->
    Mid = maps:get(<<"machine_id">>, Args, <<>>),
    case wot_auth:machine_revoke(CallerCtx, Mid) of
        {ok, _} = Ok ->
            _ = call_optional(wot_place, revoke_machine, [Mid]),
            Ok;
        Err ->
            Err
    end;

route_operation(CallerCtx, <<"machine_list">>, _Args, _Payload, _Extra) ->
    case wot_auth:machine_list(CallerCtx) of
        {ok, List} -> {ok, #{<<"machines">> => List}};
        Err -> Err
    end;

route_operation(CallerCtx, <<"reload_acls">>, Args, _Payload, _Extra) ->
    case maps:get(<<"acls_path">>, Args, undefined) of
        undefined -> wot_auth:reload_acls(CallerCtx);
        null -> wot_auth:reload_acls(CallerCtx);
        <<>> -> wot_auth:reload_acls(CallerCtx);
        _Path -> {error, {grant_denied, <<"caller-supplied `acls_path` is forbidden over API">>}}
    end;

%% ── Purge & GC (`wot_auth` + `wot_gc`) ──────────────────────────────
route_operation(CallerCtx, Method, Args, _Payload, _Extra)
  when Method =:= <<"purge">>; Method =:= <<"purge_blob">> ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    BlobId = maps:get(<<"blob_id">>, Args, maps:get(<<"id">>, Args, <<>>)),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, purge) of
        {error, _} = Err ->
            Err;
        ok ->
            CoreCaller = (prepare_core_caller(CallerCtx))#{hw_verified => true},
            case wot_gc:purge(Repo, BlobId, CoreCaller) of
                {ok, Data} ->
                    case wot_audit:log_event(
                        <<"purge">>,
                        wot_auth:principal_string(CallerCtx),
                        Repo,
                        #{<<"blob_id">> => BlobId, <<"epoch">> => maps:get(<<"epoch">>, Data, 0)}
                    ) of
                        ok ->
                            _ = wot_events:emit(attachment_purged, #{
                                repo => Repo,
                                blob_id => BlobId,
                                epoch => maps:get(<<"epoch">>, Data, 0),
                                affected_paths => []
                            }),
                            {ok, Data};
                        {error, _} = AuditErr -> AuditErr
                    end;
                Err ->
                    Err
            end
    end;

route_operation(CallerCtx, Method, Args, _Payload, _Extra)
  when Method =:= <<"attachment_s3_purge">>; Method =:= <<"attachment_purge">> ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    AttId = maps:get(<<"attachment_id">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, attachment_s3_purge) of
        {error, _} = Err ->
            Err;
        ok ->
            handle_attachment_purge(CallerCtx, Repo, AttId, Args)
    end;

route_operation(CallerCtx, <<"attachment_s3_purge_outbox_ack">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, attachment_s3_purge_outbox_ack) of
        {error, _} = Err -> Err;
        ok -> call_engine_api(CallerCtx, <<"attachment_s3_purge_outbox_ack">>, Args, <<>>)
    end;

route_operation(CallerCtx, Method, Args, Payload, _Extra)
  when Method =:= <<"attachment_s3_purge_outbox_list">>;
       Method =:= <<"attachment_s3_list_deks">>;
       Method =:= <<"attachment_s3_rewrap">>;
       Method =:= <<"attachment_s3_reap_orphans">> ->
    OpAtom = case Method of
        <<"attachment_s3_purge_outbox_list">> -> attachment_s3_purge_outbox_list;
        <<"attachment_s3_list_deks">> -> attachment_s3_list_deks;
        <<"attachment_s3_rewrap">> -> attachment_s3_rewrap;
        <<"attachment_s3_reap_orphans">> -> attachment_s3_reap_orphans
    end,
    case wot_auth:check_owner_action(CallerCtx, undefined, brain, OpAtom) of
        {error, _} = Err -> Err;
        ok -> call_engine_api(CallerCtx, Method, Args, Payload)
    end;

route_operation(CallerCtx, <<"gc_sweep">>, Args, _Payload, _Extra) ->
    case wot_auth:check_owner_action(CallerCtx, undefined, brain, gc_sweep) of
        {error, _} = Err -> Err;
        ok -> wot_gc:run_sweep(Args)
    end;

route_operation(CallerCtx, Method, Args, _Payload, _Extra)
  when Method =:= <<"store_verify">>; Method =:= <<"verify">> ->
    case wot_auth:check_owner_action(CallerCtx, undefined, brain, store_verify) of
        {error, _} = Err -> Err;
        ok -> wot_gc:verify_store(Args)
    end;

%% ── Landing (`wot_land`) ────────────────────────────────────────────
route_operation(CallerCtx, <<"submit">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    ExpRev = maps:get(<<"expected_revision_id">>, Args, <<>>),
    Stack = maps:get(<<"stack">>, Args, false),
    CoreCaller = prepare_core_caller(CallerCtx),
    {UsedLandTrain, Res} = case whereis(wot_land) of
        Pid when is_pid(Pid) ->
            {true, wot_land:submit(Repo, ChangeId, ExpRev, Stack, CoreCaller)};
        undefined ->
            {false, call_engine_api(CallerCtx, <<"submit">>, Args, <<>>)}
    end,
    case {UsedLandTrain, Res} of
        {true, {ok, _}} ->
            ok;
        _ ->
            maybe_emit_submit_event(CallerCtx, Repo, ChangeId, ExpRev, Res)
    end,
    Res;

route_operation(CallerCtx, <<"land">>, Args, _Payload, _Extra) ->
    handle_direct_land(CallerCtx, Args);

route_operation(CallerCtx, <<"status">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = to_bin(maps:get(<<"change_id">>, Args, <<>>)),
    HasListParams = (maps:get(<<"cursor">>, Args, undefined) =/= undefined)
        orelse (maps:get(<<"limit">>, Args, undefined) =/= undefined)
        orelse (maps:get(<<"revset">>, Args, undefined) =/= undefined),
    case whereis(wot_land) of
        Pid when is_pid(Pid), ChangeId =/= <<>>, not HasListParams ->
            AclCaller = apply_repo_acls_to_grant(CallerCtx, <<"status">>, Args),
            wot_land:status(Repo, ChangeId, prepare_core_caller(AclCaller));
        Pid when is_pid(Pid) ->
            case call_repo_or_single_status(CallerCtx, Repo, ChangeId, Args) of
                {ok, Data0} when is_map(Data0) ->
                    ModeBin = atom_to_binary(wot_land:get_mode(Repo), utf8),
                    {ok, Data0#{<<"landing_mode">> => ModeBin}};
                Other ->
                    Other
            end;
        undefined ->
            call_repo_or_single_status(CallerCtx, Repo, ChangeId, Args)
    end;

route_operation(CallerCtx, <<"flaky_clear">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    CheckName = maps:get(<<"check_name">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, flaky_clear) of
        {error, _} = Err ->
            Err;
        ok ->
            wot_land:flaky_clear(Repo, CheckName, prepare_core_caller(CallerCtx))
    end;

route_operation(CallerCtx, <<"set_push_policy">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Allow = maps:get(<<"allow_direct_push">>, Args, false) =:= true,
    Policy = case Allow of
        true -> allow_direct_push;
        false -> protected_main
    end,
    case wot_auth:check_owner_action(CallerCtx, Repo, root, set_push_policy) of
        {error, _} = Err ->
            Err;
        ok ->
            wot_land:set_push_policy(Repo, Policy, prepare_core_caller(CallerCtx))
    end;

route_operation(CallerCtx, <<"git_import">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, git_import) of
        {error, _} = Err ->
            Err;
        ok ->
            UrlBin = to_bin(maps:get(<<"url">>, Args, <<>>)),
            case validate_api_git_remote(UrlBin) of
                {error, _} = UrlErr ->
                    UrlErr;
                ok ->
                    Req = #{
                        <<"op">> => <<"git_import">>,
                        <<"repo">> => Repo,
                        <<"url">> => UrlBin,
                        <<"incremental">> => maps:get(<<"incremental">>, Args, false) =:= true,
                        <<"remote_api">> => true
                    },
                    Req1 = case maps:get(<<"branch">>, Args, undefined) of
                        Branch when is_binary(Branch), Branch =/= <<>> ->
                            Req#{<<"branch">> => Branch};
                        _ ->
                            Req
                    end,
                    case call_engine_raw(Req1, <<>>) of
                        {ok, Data} ->
                            case whereis(wot_ref_reg) =/= undefined andalso ets:whereis(wot_ref_writer_heads) =/= undefined of
                                true -> _ = wot_ref:refresh(Repo, <<"main">>);
                                false -> ok
                            end,
                            case wot_audit:log_event(
                                <<"git_import">>,
                                wot_auth:principal_string(CallerCtx),
                                Repo,
                                #{<<"url">> => UrlBin, <<"main_seq_last">> => maps:get(<<"main_seq_last">>, Data, 0)}
                            ) of
                                ok -> {ok, Data};
                                {error, _} = AuditErr -> AuditErr
                            end;
                        Other ->
                            Other
                    end
            end
    end;

route_operation(CallerCtx, <<"git_export">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, git_export) of
        {error, _} = Err ->
            Err;
        ok ->
            TargetBin = to_bin(maps:get(<<"target">>, Args, <<>>)),
            case validate_api_git_remote(TargetBin) of
                {error, _} = UrlErr ->
                    UrlErr;
                ok ->
                    Req = #{
                        <<"op">> => <<"git_export">>,
                        <<"repo">> => Repo,
                        <<"target">> => TargetBin,
                        <<"force_with_lease">> => maps:get(<<"force_with_lease">>, Args, false) =:= true,
                        <<"remote_api">> => true
                    },
                    case call_engine_raw(Req, <<>>) of
                        {ok, Data} ->
                            case wot_audit:log_event(
                                <<"git_export">>,
                                wot_auth:principal_string(CallerCtx),
                                Repo,
                                #{
                                    <<"target">> => TargetBin,
                                    <<"force_with_lease">> => maps:get(<<"force_with_lease">>, Args, false) =:= true
                                }
                            ) of
                                ok -> {ok, Data};
                                {error, _} = AuditErr -> AuditErr
                            end;
                        Other ->
                            Other
                    end
            end
    end;

route_operation(CallerCtx, <<"release_cherry_pick">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ReleaseName = maps:get(<<"release_name">>, Args, <<>>),
    MainSeq = maps:get(<<"main_seq">>, Args, undefined),
    case is_integer(MainSeq) andalso MainSeq > 0 of
        false ->
            {error, {path_invalid, <<"main_seq must be a positive integer">>}};
        true ->
            case wot_auth:check_owner_action(CallerCtx, Repo, root, release_cherry_pick) of
                {error, _} = Err ->
                    Err;
                ok ->
                    case whereis(wot_land) of
                        Pid when is_pid(Pid) ->
                            wot_land:release_cherry_pick(Repo, ReleaseName, MainSeq, prepare_core_caller(CallerCtx));
                        undefined ->
                            call_engine_api(CallerCtx, <<"release_cherry_pick">>, Args, <<>>)
                    end
            end
    end;

route_operation(CallerCtx, <<"notify_direct_push">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    case wot_auth:check_owner_action(CallerCtx, Repo, root, notify_direct_push) of
        {error, _} = Err ->
            Err;
        ok ->
            GitOid = maps:get(<<"git_oid">>, Args, maps:get(<<"head_oid">>, Args, <<>>)),
            Overtaken = case maps:get(<<"overtaken_changes">>, Args, []) of
                L when is_list(L) -> L;
                _ -> []
            end,
            wot_land:notify_direct_push(Repo, GitOid, Overtaken)
    end;

%% ── Reviews, Comments, Handoff, Export Names (`wot_change`) ─────────
route_operation(CallerCtx, <<"approve">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    RevId = maps:get(<<"revision_id">>, Args, <<>>),
    Verdict = maps:get(<<"verdict">>, Args, <<"approve">>),
    case check_approve_owner_action(CallerCtx, Repo, RevId) of
        {error, _} = Err ->
            Err;
        ok ->
            wot_change:approve(Repo, ChangeId, RevId, Verdict, prepare_core_caller(CallerCtx))
    end;

route_operation(CallerCtx, <<"comment">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    Res = wot_change:comment(Repo, ChangeId, Args, prepare_core_caller(CallerCtx)),
    case Res of
        {ok, Data} when is_map(Data) ->
            Ev0 = #{
                repo => Repo,
                change_id => ChangeId,
                thread_id => maps:get(<<"thread_id">>, Data, maps:get(<<"thread_id">>, Args, undefined))
            },
            Ev1 = maybe_put_affected_paths(Ev0, resolve_change_id_affected_paths(CallerCtx, Repo, ChangeId)),
            _ = wot_events:emit(review_commented, Ev1),
            Res;
        _ ->
            Res
    end;

route_operation(CallerCtx, <<"comments">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    wot_change:comments(Repo, ChangeId, prepare_core_caller(CallerCtx));

route_operation(CallerCtx, <<"handoff">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    Target = maps:get(<<"target">>, Args, maps:get(<<"target_principal">>, Args, <<>>)),
    Note = maps:get(<<"note">>, Args, undefined),
    case check_handoff_target_acls(CallerCtx, Repo, ChangeId, Target) of
        {error, _} = AclErr ->
            AclErr;
        ok ->
            Res = wot_change:handoff(Repo, ChangeId, Target, Note, prepare_core_caller(CallerCtx)),
            case Res of
                {ok, _} ->
                    Ev0 = #{
                        repo => Repo,
                        change_id => ChangeId,
                        from_principal => wot_auth:principal_string(CallerCtx),
                        to_principal => Target
                    },
                    Ev1 = maybe_put_affected_paths(Ev0, resolve_change_id_affected_paths(CallerCtx, Repo, ChangeId)),
                    _ = wot_events:emit(handoff_requested, Ev1),
                    Res;
                _ ->
                    Res
            end
    end;

route_operation(CallerCtx, <<"split_by_owner">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    wot_change:split_by_owner(Repo, ChangeId, prepare_core_caller(CallerCtx));

route_operation(CallerCtx, <<"export_name_set">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Name = maps:get(<<"name">>, Args, <<>>),
    ChangeId = maps:get(<<"change_id">>, Args, <<>>),
    wot_change:export_name_set(Repo, Name, ChangeId, prepare_core_caller(CallerCtx));

route_operation(CallerCtx, <<"export_name_list">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    wot_change:export_name_list(Repo, prepare_core_caller(CallerCtx));

route_operation(CallerCtx, <<"export_name_delete">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Name = maps:get(<<"name">>, Args, <<>>),
    wot_change:export_name_delete(Repo, Name, prepare_core_caller(CallerCtx));

%% ── Radar (`wot_radar` + `wot-engine`) ──────────────────────────────
route_operation(CallerCtx, <<"radar">>, Args, _Payload, _Extra) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Paths = [to_bin(P) || P <- to_list_safe(maps:get(<<"paths">>, Args, []))],
    MocksOn = radar_mocks_enabled(),
    LocalActiveRaw = case MocksOn andalso whereis(wot_radar) of
        Pid when is_pid(Pid) ->
            {ok, Hits} = wot_radar:query(Repo, Paths),
            [normalize_json_keys(H) || H <- Hits];
        _ ->
            []
    end,
    LocalActive = filter_radar_hits(CallerCtx, Repo, LocalActiveRaw),
    case whereis(wot_engine_port) of
        EPid when is_pid(EPid) ->
            case call_engine_api(CallerCtx, <<"radar">>, Args, <<>>) of
                {ok, #{<<"active">> := EngineHits} = Data} when is_list(EngineHits) ->
                    Combined = LocalActive ++ EngineHits,
                    {ok, Data#{
                        <<"active">> => Combined,
                        <<"local_active">> => LocalActive,
                        <<"overlaps">> => maps:get(<<"overlaps">>, Data, Combined),
                        <<"open_changes">> => maps:get(<<"open_changes">>, Data, EngineHits)
                    }};
                Other ->
                    Other
            end;
        undefined when MocksOn ->
            {ok, #{
                <<"active">> => LocalActive,
                <<"local_active">> => LocalActive,
                <<"overlaps">> => LocalActive,
                <<"open_changes">> => []
            }};
        undefined ->
            {error, brain_unreachable}
    end;

%% ── Machines, Workspaces, Exec & Caches ─────────────────────────────
route_operation(CallerCtx, <<"machine_hello">>, Args, _Payload, _Extra) ->
    handle_machine_hello(CallerCtx, Args);

route_operation(_CallerCtx, <<"fetch_obj">>, Args, _Payload, _Extra) ->
    handle_fetch_obj(Args);

route_operation(_CallerCtx, <<"get_obj_start">>, Args, _Payload, _Extra) ->
    call_engine_raw(#{<<"op">> => <<"get_obj_start">>, <<"id">> => maps:get(<<"id">>, Args, <<>>)}, <<>>);

route_operation(_CallerCtx, <<"get_obj_chunk">>, Args, _Payload, _Extra) ->
    call_engine_raw(#{
        <<"op">> => <<"get_obj_chunk">>,
        <<"id">> => maps:get(<<"id">>, Args, <<>>),
        <<"chunk_idx">> => maps:get(<<"chunk_idx">>, Args, 0)
    }, <<>>);

route_operation(_CallerCtx, <<"get_obj_end">>, Args, _Payload, _Extra) ->
    call_engine_raw(#{<<"op">> => <<"get_obj_end">>, <<"id">> => maps:get(<<"id">>, Args, <<>>)}, <<>>);

route_operation(_CallerCtx, <<"action_cache_lookup">>, Args, _Payload, _Extra) ->
    count_cache_lookup(action_cache, call_engine_raw(#{
        <<"op">> => <<"action_cache_lookup">>,
        <<"action_id">> => maps:get(<<"action_id">>, Args, <<>>),
        <<"acl_domain_hash">> => maps:get(<<"acl_domain_hash">>, Args, <<>>)
    }, <<>>));

route_operation(CallerCtx, <<"action_cache_store">>, Args, _Payload, _Extra) ->
    ActionId = maps:get(<<"action_id">>, Args, <<>>),
    AclHash = maps:get(<<"acl_domain_hash">>, Args, <<>>),
    ResultId = maps:get(<<"result_id">>, Args, <<>>),
    case call_engine_raw(#{
        <<"op">> => <<"action_cache_store">>,
        <<"action_id">> => ActionId,
        <<"acl_domain_hash">> => AclHash,
        <<"result_id">> => ResultId
    }, <<>>) of
        {ok, Data} ->
            case wot_audit:log_event(
                <<"action_cache_store">>,
                wot_auth:principal_string(CallerCtx),
                undefined,
                #{<<"action_id">> => ActionId, <<"result_id">> => ResultId}
            ) of
                ok -> {ok, Data};
                {error, _} = AuditErr -> AuditErr
            end;
        Err ->
            Err
    end;

route_operation(CallerCtx, <<"ws_open">>, Args, _Payload, _Extra) ->
    handle_ws_open(CallerCtx, Args);
route_operation(_CallerCtx, <<"ws_snapshot">>, Args, _Payload, _Extra) ->
    handle_ws_snapshot(Args);
route_operation(_CallerCtx, <<"ws_usage">>, Args, _Payload, _Extra) ->
    handle_ws_usage(Args);
route_operation(_CallerCtx, <<"ws_sleep">>, Args, _Payload, _Extra) ->
    handle_ws_sleep(Args);
route_operation(_CallerCtx, <<"ws_wake">>, Args, _Payload, _Extra) ->
    handle_ws_wake(Args);
route_operation(_CallerCtx, <<"ws_sync">>, Args, _Payload, _Extra) ->
    handle_ws_sync(Args);
route_operation(_CallerCtx, <<"ws_close">>, Args, _Payload, _Extra) ->
    handle_ws_close(Args);

route_operation(_CallerCtx, <<"disk_stat">>, Args, _Payload, _Extra) ->
    Mid = maps:get(<<"machine">>, Args, maps:get(<<"machine_id">>, Args, <<>>)),
    case wot_events:space_disk_stat(Mid) of
        {ok, BytesFree, CacheBytes} ->
            {ok, #{
                <<"machine">> => Mid,
                <<"bytes_free">> => BytesFree,
                <<"cache_bytes">> => CacheBytes
            }};
        Err ->
            Err
    end;

route_operation(_CallerCtx, <<"evict_cache">>, Args, _Payload, _Extra) ->
    Mid = maps:get(<<"machine">>, Args, maps:get(<<"machine_id">>, Args, <<>>)),
    TargetBytes = maps:get(<<"target_bytes">>, Args, 0),
    case wot_events:space_evict_cache(Mid, TargetBytes) of
        {ok, Freed} ->
            {ok, #{
                <<"machine">> => Mid,
                <<"freed_bytes">> => Freed
            }};
        Err ->
            Err
    end;

route_operation(_CallerCtx, <<"exec_run">>, Args, _Payload, _Extra) ->
    ActionB64 = maps:get(<<"action_cbor">>, Args, <<>>),
    InputRoot = maps:get(<<"input_root">>, Args, <<>>),
    TimeoutS = maps:get(<<"timeout_s">>, Args, 300),
    ActionBytes = try base64:decode(ActionB64) catch _:_ -> ActionB64 end,
    case wot_events:exec_action(ActionBytes, to_bin(InputRoot), TimeoutS) of
        {ok, SignedResCbor} ->
            {ok, #{<<"signed_action_result_cbor_b64">> => base64:encode(SignedResCbor)}};
        Err ->
            Err
    end;

route_operation(CallerCtx, <<"sccache_get">>, Args, _Payload, _Extra) ->
    handle_sccache_get(CallerCtx, Args);

%% ── Staged Large-File `bao_chunk` Uploads for `commit` ──────────────
route_operation(CallerCtx, <<"put_obj_start">>, Args, _Payload, _Extra) ->
    Id = maps:get(<<"id">>, Args, <<>>),
    TotalLen = maps:get(<<"total_len">>, Args, 0),
    ReqBase = #{
        <<"op">> => <<"put_obj_start">>,
        <<"id">> => Id,
        <<"total_len">> => TotalLen
    },
    Req = maybe_add_caller_principal(CallerCtx, ReqBase),
    call_engine_raw(Req, <<>>);

route_operation(CallerCtx, <<"put_obj_chunk">>, Args, Payload, _Extra) ->
    ReqBase = #{
        <<"op">> => <<"put_obj_chunk">>,
        <<"id">> => maps:get(<<"id">>, Args, <<>>),
        <<"chunk_idx">> => maps:get(<<"chunk_idx">>, Args, 0)
    },
    Req = maybe_add_caller_principal(CallerCtx, ReqBase),
    call_engine_raw(Req, Payload);

route_operation(CallerCtx, <<"put_obj_end">>, Args, _Payload, _Extra) ->
    ReqBase = #{
        <<"op">> => <<"put_obj_end">>,
        <<"id">> => maps:get(<<"id">>, Args, <<>>)
    },
    Req = maybe_add_caller_principal(CallerCtx, ReqBase),
    call_engine_raw(Req, <<>>);

%% ── §7 Streaming `commit` & `read` and Remaining VCS Server API ─────
route_operation(CallerCtx, <<"commit">>, Args, Payload, ExtraInFrames) ->
    handle_streaming_commit(CallerCtx, Args, Payload, ExtraInFrames);

route_operation(CallerCtx, <<"read">>, Args, _Payload, _ExtraInFrames) ->
    maybe_derive_fence(Args),
    case call_engine_api(CallerCtx, <<"read">>, Args, <<>>) of
        {ok, Data, ExtraFrames} when is_map(Data) ->
            CleanData = case is_agent_caller(CallerCtx) of
                true -> maps:without([<<"root">>, <<"id">>], Data);
                false -> Data
            end,
            {ok, CleanData, ExtraFrames};
        {ok, Data} when is_map(Data) ->
            CleanData = case is_agent_caller(CallerCtx) of
                true -> maps:without([<<"root">>, <<"id">>], Data);
                false -> Data
            end,
            {ok, CleanData};
        Err ->
            Err
    end;

route_operation(CallerCtx, <<"bundle_import">>, Args, Payload, ExtraInFrames) ->
    case reassemble_inbound_payload(Args, Payload, ExtraInFrames) of
        {error, _} = Err ->
            Err;
        {ok, EffectivePayload, CleanArgs} ->
            case call_engine_api(CallerCtx, <<"bundle_import">>, CleanArgs, EffectivePayload) of
                {ok, #{<<"changes">> := Changes} = Data} ->
                    case verify_trusted_bundle_signature(EffectivePayload) of
                        true ->
                            Repo = maps:get(<<"repo">>, CleanArgs, <<>>),
                            Updated = mark_bundle_changes_verified(Repo, Changes),
                            {ok, Data#{<<"changes">> => Updated}};
                        false ->
                            {ok, Data}
                    end;
                Other ->
                    Other
            end
    end;

route_operation(CallerCtx, <<"sync_pull">>, Args, _Payload, _ExtraInFrames) ->
    handle_sync_pull(CallerCtx, Args);

route_operation(CallerCtx, <<"sync_push">>, Args, Payload, ExtraInFrames) ->
    handle_sync_push(CallerCtx, Args, Payload, ExtraInFrames);

route_operation(_CallerCtx, <<"forge_on_change_landed">>, _Args, _Payload, _ExtraInFrames) ->
    {error, {grant_denied, <<"forge_on_change_landed is internal to @brain">>}};

route_operation(CallerCtx, Method, Args, Payload, _ExtraInFrames)
  when Method =:= <<"thread_create">>;
       Method =:= <<"thread_edit">>;
       Method =:= <<"thread_post_create">>;
       Method =:= <<"thread_link_change">>;
       Method =:= <<"thread_close">>;
       Method =:= <<"thread_reopen">>;
       Method =:= <<"thread_promote">>;
       Method =:= <<"thread_accept_answer">>;
       Method =:= <<"thread_lock">> ->
    case call_engine_api(CallerCtx, Method, Args, Payload) of
        {ok, Data} = OkRes ->
            emit_forge_event(Method, Args, Data),
            OkRes;
        Other ->
            Other
    end;

route_operation(CallerCtx, <<"stream_blob">>, Args, _Payload, _ExtraInFrames) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    AttId = maps:get(<<"attachment_id">>, Args, <<>>),
    BlobId = maps:get(<<"id">>, Args, <<>>),
    case {Repo, AttId, BlobId} of
        {R, A, B} when is_binary(R), R =/= <<>>, is_binary(A), A =/= <<>>, is_binary(B), B =/= <<>> ->
            case call_engine_api(
                CallerCtx,
                <<"attachment_info">>,
                #{<<"repo">> => R, <<"attachment_id">> => A},
                <<>>
            ) of
                {error, _} = Err ->
                    Err;
                {ok, #{<<"purged">> := true}} ->
                    {error, {purged, <<"attachment has been physically purged">>}};
                {ok, #{<<"blob_id">> := B}} ->
                    CheckedCtx = apply_repo_acls_to_grant(CallerCtx, <<"attachment_info">>, Args),
                    Req0 = #{
                        <<"op">> => <<"stream_blob">>,
                        <<"repo">> => R,
                        <<"id">> => B,
                        <<"caller_principal">> => wot_auth:caller_principal_json(CheckedCtx)
                    },
                    Req1 = case maps:get(<<"offset">>, Args, undefined) of
                        Off when is_integer(Off), Off >= 0 -> Req0#{<<"offset">> => Off};
                        _ -> Req0
                    end,
                    Req2 = case maps:get(<<"len">>, Args, undefined) of
                        Len when is_integer(Len), Len > 0 -> Req1#{<<"len">> => min(Len, 1048576)};
                        _ -> Req1#{<<"len">> => 1048576}
                    end,
                    call_engine_raw(Req2, <<>>);
                {ok, _} ->
                    {error, {acl_denied, <<"attachment blob digest mismatch">>}}
            end;
        {R, <<>>, B} when is_binary(R), R =/= <<>>, is_binary(B), B =/= <<>> ->
            case maps:get(via_gateway, CallerCtx, false) of
                true ->
                    CheckedCtx = apply_repo_acls_to_grant(CallerCtx, <<"read">>, Args),
                    Req0 = #{
                        <<"op">> => <<"stream_blob">>,
                        <<"repo">> => R,
                        <<"id">> => B,
                        <<"caller_principal">> => wot_auth:caller_principal_json(CheckedCtx)
                    },
                    Req1 = case maps:get(<<"offset">>, Args, undefined) of
                        Off when is_integer(Off), Off >= 0 -> Req0#{<<"offset">> => Off};
                        _ -> Req0
                    end,
                    Req2 = case maps:get(<<"len">>, Args, undefined) of
                        Len when is_integer(Len), Len > 0 -> Req1#{<<"len">> => min(Len, 1048576)};
                        _ -> Req1#{<<"len">> => 1048576}
                    end,
                    call_engine_raw(Req2, <<>>);
                false ->
                    {error, {grant_denied, <<"stream_blob over client TLS requires repo and attachment_id">>}}
            end;
        _ ->
            {error, {grant_denied, <<"stream_blob over client TLS requires repo and attachment_id">>}}
    end;

route_operation(CallerCtx, <<"batch_read">>, Args, _Payload, _ExtraInFrames) ->
    handle_batch_read(CallerCtx, Args);

route_operation(CallerCtx, <<"impact">>, Args, Payload, _ExtraInFrames) ->
    maybe_derive_fence(Args),
    case call_engine_api(CallerCtx, <<"impact">>, Args, Payload) of
        {ok, Data} when is_map(Data) ->
            {ok, fuse_impact_radar(CallerCtx, Args, Data)};
        Other ->
            Other
    end;

route_operation(CallerCtx, Method, Args, Payload, ExtraInFrames) ->
    case is_known_vcs_method(Method) of
        true ->
            case wot_grant:is_mutating_method(Method) of
                false -> maybe_derive_fence(Args);
                true -> ok
            end,
            case reassemble_inbound_payload(Args, Payload, ExtraInFrames) of
                {error, _} = Err ->
                    Err;
                {ok, EffectivePayload, CleanArgs} ->
                    Res = call_engine_api(CallerCtx, Method, CleanArgs, EffectivePayload),
                    maybe_refresh_main_after_mutation(Method, CleanArgs, Res),
                    Res
            end;
        false ->
            {error, {not_found, <<"unknown API operation `", Method/binary, "`">>}}
    end.

-spec maybe_refresh_main_after_mutation(binary(), map(), term()) -> ok.
maybe_refresh_main_after_mutation(<<"land">>, Args, {ok, _}) ->
    case {whereis(wot_ref_reg), maps:get(<<"repo">>, Args, undefined)} of
        {Pid, Repo} when is_pid(Pid), is_binary(Repo), Repo =/= <<>> ->
            _ = wot_ref:refresh(Repo, <<"main">>),
            ok;
        _ ->
            ok
    end;
maybe_refresh_main_after_mutation(_Method, _Args, _Res) ->
    ok.

is_known_vcs_method(<<"list">>) -> true;
is_known_vcs_method(<<"stat">>) -> true;
is_known_vcs_method(<<"diff">>) -> true;
is_known_vcs_method(<<"show">>) -> true;
is_known_vcs_method(<<"log">>) -> true;
is_known_vcs_method(<<"build">>) -> true;
is_known_vcs_method(<<"blame">>) -> true;
is_known_vcs_method(<<"merge_base">>) -> true;
is_known_vcs_method(<<"resolve_prefix">>) -> true;
is_known_vcs_method(<<"search">>) -> true;
is_known_vcs_method(<<"findings">>) -> true;
is_known_vcs_method(<<"symbols">>) -> true;
is_known_vcs_method(<<"symbols_ingest">>) -> true;
is_known_vcs_method(<<"map">>) -> true;
is_known_vcs_method(<<"impact">>) -> true;
is_known_vcs_method(<<"change_create">>) -> true;
is_known_vcs_method(<<"change_amend">>) -> true;
is_known_vcs_method(<<"move_change">>) -> true;
is_known_vcs_method(<<"split_change">>) -> true;
is_known_vcs_method(<<"fold_change">>) -> true;
is_known_vcs_method(<<"describe">>) -> true;
is_known_vcs_method(<<"undo_change">>) -> true;
is_known_vcs_method(<<"resolve_conflict">>) -> true;
is_known_vcs_method(<<"drop_change">>) -> true;
is_known_vcs_method(<<"check">>) -> true;
is_known_vcs_method(<<"land">>) -> true;
is_known_vcs_method(<<"pin">>) -> true;
is_known_vcs_method(<<"unpin">>) -> true;
is_known_vcs_method(<<"release_create">>) -> true;
is_known_vcs_method(<<"sync_pull">>) -> true;
is_known_vcs_method(<<"sync_push">>) -> true;
is_known_vcs_method(<<"bundle_import">>) -> true;
is_known_vcs_method(<<"thread_create">>) -> true;
is_known_vcs_method(<<"thread_list">>) -> true;
is_known_vcs_method(<<"thread_get">>) -> true;
is_known_vcs_method(<<"thread_edit">>) -> true;
is_known_vcs_method(<<"thread_post_create">>) -> true;
is_known_vcs_method(<<"thread_link_change">>) -> true;
is_known_vcs_method(<<"thread_close">>) -> true;
is_known_vcs_method(<<"thread_reopen">>) -> true;
is_known_vcs_method(<<"thread_promote">>) -> true;
is_known_vcs_method(<<"thread_accept_answer">>) -> true;
is_known_vcs_method(<<"thread_lock">>) -> true;
is_known_vcs_method(<<"attachment_stage">>) -> true;
is_known_vcs_method(<<"attachment_upload_init">>) -> true;
is_known_vcs_method(<<"attachment_upload_chunk">>) -> true;
is_known_vcs_method(<<"attachment_upload_finish">>) -> true;
is_known_vcs_method(<<"attachment_info">>) -> true;
is_known_vcs_method(<<"attachment_s3_stage">>) -> true;
is_known_vcs_method(<<"attachment_s3_complete">>) -> true;
is_known_vcs_method(<<"attachment_s3_read_meta">>) -> true;
is_known_vcs_method(<<"attachment_s3_purge">>) -> true;
is_known_vcs_method(<<"attachment_s3_purge_outbox_list">>) -> true;
is_known_vcs_method(<<"attachment_s3_purge_outbox_ack">>) -> true;
is_known_vcs_method(<<"attachment_s3_list_deks">>) -> true;
is_known_vcs_method(<<"attachment_s3_rewrap">>) -> true;
is_known_vcs_method(<<"attachment_s3_reap_orphans">>) -> true;
is_known_vcs_method(_) -> false.

is_forge_method_srv(M) ->
    lists:member(M, [
        <<"thread_create">>, <<"thread_list">>, <<"thread_get">>,
        <<"thread_edit">>, <<"thread_post_create">>, <<"thread_link_change">>,
        <<"thread_close">>, <<"thread_reopen">>, <<"thread_promote">>,
        <<"thread_accept_answer">>, <<"thread_lock">>,
        <<"attachment_stage">>, <<"attachment_upload_init">>,
        <<"attachment_upload_chunk">>, <<"attachment_upload_finish">>,
        <<"attachment_info">>,
        <<"attachment_s3_stage">>, <<"attachment_s3_complete">>,
        <<"attachment_s3_read_meta">>
    ]).

emit_forge_event(Method, Args, Data) when is_map(Data) ->
    Repo = maps:get(<<"repo">>, Data, maps:get(<<"repo">>, Args, <<>>)),
    AffectedPaths = case maps:get(<<"path_scope">>, Data, maps:get(<<"path_scope">>, Args, undefined)) of
        PS when is_binary(PS), PS =/= <<>> -> [PS];
        _ -> []
    end,
    EventName = case Method of
        <<"thread_create">> ->
            case maps:get(<<"kind">>, Data, maps:get(<<"kind">>, Args, <<"issue">>)) of
                <<"discussion">> -> discussion_created;
                _ -> issue_created
            end;
        <<"thread_promote">> ->
            issue_created;
        <<"thread_post_create">> ->
            issue_or_discussion_commented(Data, Args);
        <<"thread_accept_answer">> ->
            discussion_updated;
        _ ->
            case maps:get(<<"kind">>, Data, maps:get(<<"kind">>, Args, <<"issue">>)) of
                <<"discussion">> -> discussion_updated;
                _ -> issue_updated
            end
    end,
    Payload = (Data#{
        repo => Repo,
        affected_paths => AffectedPaths
    }),
    _ = wot_events:emit(EventName, Payload),
    ok;
emit_forge_event(_, _, _) ->
    ok.

issue_or_discussion_commented(Data, Args) ->
    case maps:get(<<"kind">>, Data, maps:get(<<"kind">>, Args, <<"issue">>)) of
        <<"discussion">> -> discussion_commented;
        _ -> issue_commented
    end.

%%--------------------------------------------------------------------
%% Streaming `commit` (§7, §21.1–21.2)
%%--------------------------------------------------------------------

handle_streaming_commit(CallerCtx, Args0, Payload0, ExtraInFrames) ->
    Edits0 = to_list_safe(maps:get(<<"edits">>, Args0, [])),
    case validate_commit_edits_no_hashes_or_b64(Edits0) of
        {error, _} = Err ->
            Err;
        ok ->
            case prepare_commit_payload(CallerCtx, Args0, Edits0, Payload0, ExtraInFrames) of
                {error, _} = Err ->
                    Err;
                {ok, Args1, EffectivePayload} ->
                    case call_engine_api(CallerCtx, <<"commit">>, Args1, EffectivePayload) of
                        {ok, Data} = Ok when is_map(Data) ->
                            maybe_emit_commit_conflict_event(Args1, Data),
                            Ok;
                        Other ->
                            Other
                    end
            end
    end.

%% §7: "large files streamed as RawPayload bao_chunk frames; hashes supplied by the caller are refused"
%% §21.2: "never data_b64"
validate_commit_edits_no_hashes_or_b64([]) ->
    ok;
validate_commit_edits_no_hashes_or_b64([Edit | Rest]) when is_map(Edit) ->
    Forbidden = [<<"data_b64">>, <<"content_b64">>, <<"bytes_b64">>, <<"blob_id">>, <<"hash">>, <<"blake3">>],
    case lists:any(fun(K) -> maps:is_key(K, Edit) end, Forbidden) of
        true ->
            {error, {path_invalid, <<"commit write_bytes refuses caller-supplied hashes and base64 payloads">>}};
        false ->
            validate_commit_edits_no_hashes_or_b64(Rest)
    end;
validate_commit_edits_no_hashes_or_b64(_) ->
    {error, path_invalid}.

prepare_commit_payload(_CallerCtx, Args, _Edits, Payload, []) ->
    unpack_header_payload(Args, Payload);
prepare_commit_payload(CallerCtx, Args, Edits, FirstPayload, ExtraInFrames) ->
    %% If edits specify `stream_id` (`blake3:...`) with `bao_chunk` frames, stage via
    %% `wot-engine` `put_obj_start` / `put_obj_chunk` / `put_obj_end` (`<= 1 MiB` per frame, up to 256 MiB!).
    case find_bao_stream_id(Edits, ExtraInFrames) of
        {ok, StreamObjId, TotalBytes} ->
            case stage_bao_stream_to_engine(CallerCtx, StreamObjId, TotalBytes, ExtraInFrames) of
                {error, _} = Err ->
                    Err;
                {ok, UploadId} ->
                    Edits1 = rewrite_streamed_edit(Edits, StreamObjId, UploadId),
                    {ok, Args#{<<"edits">> => Edits1}, <<>>}
            end;
        none ->
            FirstUnpacked = case FirstPayload of
                <<>> -> {ok, <<>>};
                _ -> unpack_header_payload_bytes(Args, FirstPayload)
            end,
            ChunkUnpacked = [unpack_header_payload_bytes(H, P) || {H, P} <- ExtraInFrames],
            AllUnpacked = [FirstUnpacked | ChunkUnpacked],
            case lists:keyfind(error, 1, AllUnpacked) of
                {error, _} = Err ->
                    Err;
                false ->
                    RawCombined = iolist_to_binary([B || {ok, B} <- AllUnpacked]),
                    case byte_size(RawCombined) =< ?MAX_INLINE_COMMIT_PAYLOAD of
                        true ->
                            {ok, Args, RawCombined};
                        false ->
                            {error, frame_too_large}
                    end
            end
    end.

unpack_header_payload(Hdr, Raw) ->
    case unpack_header_payload_bytes(Hdr, Raw) of
        {ok, Unpacked} -> {ok, Hdr, Unpacked};
        {error, _} = Err -> Err
    end.

unpack_header_payload_bytes(Hdr, Raw) when is_map(Hdr), is_binary(Raw) ->
    case maps:get(<<"encoding">>, Hdr, undefined) of
        <<"bao_v1">> ->
            unpack_bao_v1_packet(Raw);
        _ ->
            {ok, Raw}
    end;
unpack_header_payload_bytes(_, Raw) ->
    {ok, Raw}.

unpack_bao_v1_packet(<<Flag:8, _ChunkIdx:64/big, ProofLen:32/big, Rest/binary>>)
  when (Flag =:= 0 orelse Flag =:= 1), byte_size(Rest) >= ProofLen ->
    <<_Proof:ProofLen/binary, Data/binary>> = Rest,
    {ok, Data};
unpack_bao_v1_packet(_) ->
    {error, path_invalid}.

find_bao_stream_id(Edits, ExtraInFrames) ->
    FromEdit = lists:filtermap(
        fun(E) ->
            case maps:get(<<"bao_root">>, E, maps:get(<<"stream_id">>, E, undefined)) of
                Id when is_binary(Id), byte_size(Id) > 0 ->
                    Total = maps:get(<<"total_bytes">>, E, 0),
                    {true, {Id, Total}};
                _ ->
                    false
            end
        end,
        Edits
    ),
    case FromEdit of
        [{Id, Total} | _] ->
            {ok, Id, Total};
        [] ->
            case ExtraInFrames of
                [{#{<<"id">> := Id, <<"total_len">> := Total}, _} | _] ->
                    {ok, Id, Total};
                _ ->
                    none
            end
    end.

stage_bao_stream_to_engine(CallerCtx, ObjId, TotalBytes, ExtraInFrames) ->
    StartReq = maybe_add_caller_principal(CallerCtx, #{
        <<"op">> => <<"put_obj_start">>,
        <<"id">> => ObjId,
        <<"total_len">> => TotalBytes
    }),
    case call_engine_raw(StartReq, <<>>) of
        {error, _} = Err ->
            Err;
        {ok, _} ->
            case send_bao_chunks_to_engine(CallerCtx, ObjId, ExtraInFrames, 0) of
                {error, _} = Err ->
                    Err;
                ok ->
                    EndReq = maybe_add_caller_principal(CallerCtx, #{
                        <<"op">> => <<"put_obj_end">>,
                        <<"id">> => ObjId
                    }),
                    case call_engine_raw(EndReq, <<>>) of
                        {ok, #{<<"upload_id">> := UploadId}} -> {ok, UploadId};
                        {ok, #{<<"id">> := Id}} -> {ok, Id};
                        {error, _} = Err -> Err
                    end
            end
    end.

send_bao_chunks_to_engine(_CallerCtx, _ObjId, [], _Idx) ->
    ok;
send_bao_chunks_to_engine(CallerCtx, ObjId, [{Hdr, Packet} | Rest], DefaultIdx) ->
    Idx = maps:get(<<"chunk_idx">>, Hdr, DefaultIdx),
    Req = maybe_add_caller_principal(CallerCtx, #{
        <<"op">> => <<"put_obj_chunk">>,
        <<"id">> => ObjId,
        <<"chunk_idx">> => Idx
    }),
    case call_engine_raw(Req, Packet) of
        {ok, _} -> send_bao_chunks_to_engine(CallerCtx, ObjId, Rest, Idx + 1);
        {error, _} = Err -> Err
    end.

rewrite_streamed_edit(Edits, StreamObjId, UploadId) ->
    lists:map(
        fun(E) ->
            case maps:get(<<"bao_root">>, E, maps:get(<<"stream_id">>, E, undefined)) of
                StreamObjId ->
                    Clean = maps:without([<<"bao_root">>, <<"stream_id">>, <<"total_bytes">>], E),
                    Clean#{<<"upload_id">> => UploadId};
                _ ->
                    E
            end
        end,
        Edits
    ).

check_approve_owner_action(CallerCtx, Repo, RevId) ->
    case extract_rev_dirs(CallerCtx, Repo, RevId) of
        [] ->
            wot_auth:check_owner_action(CallerCtx, Repo, root, approve);
        Dirs ->
            Scopes = [{dir, Dir} || Dir <- Dirs],
            wot_auth:check_owner_actions(CallerCtx, Repo, Scopes, approve)
    end.

extract_rev_dirs(CallerCtx, Repo, RevId) ->
    case whereis(wot_engine_port) of
        undefined ->
            [];
        _Port ->
            case call_engine_api(CallerCtx, <<"show">>, #{<<"repo">> => Repo, <<"rev">> => RevId}, <<>>) of
                {ok, ShowData} when is_map(ShowData) ->
                    Paths = extract_show_paths(ShowData),
                    lists:usort([path_parent_dir(P) || P <- Paths, P =/= <<>>]);
                _ ->
                    []
            end
    end.

extract_show_paths(ShowData) when is_map(ShowData) ->
    case maps:get(<<"changed_paths">>, ShowData, undefined) of
        Ps when is_list(Ps), Ps =/= [] ->
            [to_bin(P) || P <- Ps, P =/= undefined, P =/= null, to_bin(P) =/= <<>>];
        _ ->
            Changed = maps:get(<<"changed">>, ShowData, []),
            [to_bin(maps:get(<<"path">>, E, <<>>)) || E <- Changed, is_map(E), maps:get(<<"path">>, E, <<>>) =/= <<>>]
    end.

path_parent_dir(Path0) ->
    Path = trim_slashes_bin(to_bin(Path0)),
    case binary:split(Path, <<"/">>, [global]) of
        [] -> <<>>;
        [_] -> <<>>;
        Parts -> iolist_to_binary(lists:join(<<"/">>, lists:droplast(Parts)))
    end.

%%--------------------------------------------------------------------
%% Machine Hello, Object Fetch, Workspaces & `sccache_get`
%%--------------------------------------------------------------------

handle_machine_hello(#{principal_kind := machine, machine_id := Mid} = CallerCtx, Args)
  when is_binary(Mid), Mid =/= <<>> ->
    ArgsMid = to_bin(maps:get(<<"machine_id">>, Args, Mid)),
    case ArgsMid =:= <<>> orelse ArgsMid =:= Mid of
        false ->
            {error, unauthenticated};
        true ->
            ClientEpoch = maps:get(<<"purge_epoch">>, Args, 0),
            FreeBytes = maps:get(<<"cache_free_bytes">>, Args, 0),
            BrainEpoch = case whereis(wot_gc) of
                Pid when is_pid(Pid) -> wot_gc:purge_epoch();
                undefined -> 0
            end,
            MissedTombs = case whereis(wot_gc) of
                Pid2 when is_pid(Pid2) -> wot_gc:tombs_since(ClientEpoch);
                undefined -> []
            end,
            _ = call_optional(wot_place, register_machine, [#{
                machine_id => Mid,
                capabilities => maps:get(capabilities, CallerCtx, [<<"host">>]),
                bytes_free => FreeBytes,
                purge_epoch => ClientEpoch
            }]),
            {ok, #{
                <<"brain_purge_epoch">> => BrainEpoch,
                <<"missed_tombs">> => MissedTombs
            }}
    end;
handle_machine_hello(_, _) ->
    {error, unauthenticated}.

handle_fetch_obj(Args) ->
    ObjId = maps:get(<<"id">>, Args, <<>>),
    case call_engine_raw(#{<<"op">> => <<"get_obj_start">>, <<"id">> => ObjId}, <<>>) of
        {error, _} = Err ->
            Err;
        {ok, #{<<"chunks">> := TotalChunks} = StartData} ->
            case fetch_all_obj_chunks(ObjId, 0, TotalChunks, []) of
                {error, _} = Err ->
                    _ = call_engine_raw(#{<<"op">> => <<"get_obj_end">>, <<"id">> => ObjId}, <<>>),
                    Err;
                {ok, ChunkFrames} ->
                    _ = call_engine_raw(#{<<"op">> => <<"get_obj_end">>, <<"id">> => ObjId}, <<>>),
                    {ok, StartData, ChunkFrames}
            end
    end.

fetch_all_obj_chunks(_ObjId, Idx, Total, Acc) when Idx >= Total ->
    {ok, lists:reverse(Acc)};
fetch_all_obj_chunks(ObjId, Idx, Total, Acc) ->
    Port = application:get_env(wot_core, engine_port, wot_engine_port),
    Req = #{<<"op">> => <<"get_obj_chunk">>, <<"id">> => ObjId, <<"chunk_idx">> => Idx},
    case wot_port:call(Port, Req, <<>>, 15000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, Packet, _} ->
            fetch_all_obj_chunks(ObjId, Idx + 1, Total, [{Data, Packet} | Acc]);
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, Err};
        {error, _} = Err ->
            Err
    end.

ws_mocks_enabled() ->
    application:get_env(wot_api, ws_mock_enabled, false) =:= true.

radar_mocks_enabled() ->
    (application:get_env(wot_api, radar_mock_enabled, false) =:= true)
        orelse ws_mocks_enabled()
        orelse (application:get_env(wot_core, radar_mock_enabled, false) =:= true).

handle_direct_land(CallerCtx, Args0) ->
    Repo = to_bin(maps:get(<<"repo">>, Args0, <<>>)),
    ChangeId = to_bin(maps:get(<<"change_id">>, Args0, <<>>)),
    ExpRevOpt = first_nonempty_bin([
        maps:get(<<"expected_revision_id">>, Args0, undefined),
        maps:get(<<"expected_change_rev">>, Args0, undefined)
    ]),
    NormArgs0 = maps:remove(<<"expected_change_rev">>, Args0),
    NormArgs = case ExpRevOpt of
        undefined -> NormArgs0;
        ExpBin -> NormArgs0#{<<"expected_revision_id">> => ExpBin}
    end,
    case precheck_direct_land(CallerCtx, Repo, ChangeId, ExpRevOpt) of
        {error, _} = PreErr ->
            ErrRev = case ExpRevOpt of undefined -> <<>>; ER -> ER end,
            maybe_emit_submit_event(CallerCtx, Repo, ChangeId, ErrRev, PreErr),
            PreErr;
        {ok, ChangedPaths} ->
            OpenIssuesBefore = list_open_repo_issue_nums(Repo),
            Res = call_engine_api(CallerCtx, <<"land">>, NormArgs, <<>>),
            case Res of
                {ok, Data} when is_map(Data) ->
                    Seq = maps:get(<<"main_seq">>, Data, 0),
                    LandedRev = to_bin(maps:get(
                        <<"rev_id">>,
                        Data,
                        case ExpRevOpt of undefined -> <<>>; ER2 -> ER2 end
                    )),
                    refresh_refs_after_direct_land(Repo, Seq, LandedRev),
                    EffPaths = case ChangedPaths of
                        [_ | _] -> ChangedPaths;
                        [] ->
                            case resolve_change_affected_paths(CallerCtx, Repo, LandedRev) of
                                Ps when is_list(Ps) -> Ps;
                                _ -> []
                            end
                    end,
                    case wot_audit:log_event(
                        <<"land">>,
                        wot_auth:principal_string(CallerCtx),
                        Repo,
                        #{
                            <<"change_id">> => ChangeId,
                            <<"main_seq">> => Seq,
                            <<"rev_id">> => LandedRev
                        }
                    ) of
                        ok ->
                            _ = wot_events:emit(change_landed, #{
                                repo => Repo,
                                change_id => ChangeId,
                                revision_id => LandedRev,
                                main_seq => Seq,
                                affected_paths => EffPaths
                            }),
                            emit_direct_land_closed_issues(Repo, ChangeId, Seq, OpenIssuesBefore),
                            {ok, Data};
                        {error, _} = AuditErr ->
                            AuditErr
                    end;
                {error, _} = Err ->
                    ErrRev = case ExpRevOpt of undefined -> <<>>; ER3 -> ER3 end,
                    maybe_emit_submit_event(CallerCtx, Repo, ChangeId, ErrRev, Err),
                    Err;
                Other ->
                    Other
            end
    end.

precheck_direct_land(CallerCtx, Repo, ChangeId, ExpRevOpt) ->
    BrainCtx = internal_brain_caller_ctx(),
    StatusRes = case whereis(wot_engine_port) of
        undefined ->
            undefined;
        _ ->
            call_engine_api(BrainCtx, <<"status">>, #{<<"repo">> => Repo, <<"change_id">> => ChangeId}, <<>>)
    end,
    case StatusRes of
        {ok, StatusMap} when is_map(StatusMap) ->
            TipRev = to_bin(maps:get(
                <<"rev_id">>,
                StatusMap,
                maps:get(<<"head_rev">>, StatusMap, case ExpRevOpt of undefined -> <<>>; ER -> ER end)
            )),
            ChecksOnRev = to_list_safe(maps:get(<<"checks">>, StatusMap, [])),
            Approvals = to_list_safe(maps:get(<<"approvals">>, StatusMap, [])),
            {ChangedPaths, RevBy} = case TipRev of
                <<>> ->
                    {[], undefined};
                _ ->
                    case call_engine_api(BrainCtx, <<"show">>, #{<<"repo">> => Repo, <<"rev">> => TipRev}, <<>>) of
                        {ok, ShowMap} when is_map(ShowMap) ->
                            {extract_show_paths(ShowMap), maps:get(<<"by">>, ShowMap, undefined)};
                        _ ->
                            {[], undefined}
                    end
            end,
            case check_direct_land_path_permissions(CallerCtx, Repo, ChangedPaths) of
                {error, _} = PermErr ->
                    PermErr;
                ok ->
                    PolicyRes = case whereis(wot_land) of
                        Pid when is_pid(Pid) ->
                            wot_land:check_direct_land_policy(Repo, ChecksOnRev, prepare_core_caller(CallerCtx));
                        undefined ->
                            case is_agent_caller(CallerCtx) of
                                true -> {error, user_session_required};
                                false -> ok
                            end
                    end,
                    case PolicyRes of
                        {error, _} = PolErr ->
                            PolErr;
                        ok ->
                            DiffRev = #{
                                <<"approvals">> => Approvals,
                                <<"checks">> => ChecksOnRev,
                                <<"by">> => RevBy
                            },
                            case wot_auth:evaluate_change_owners(Repo, ChangedPaths, DiffRev, CallerCtx) of
                                {ok, #{<<"satisfied">> := true}} ->
                                    {ok, ChangedPaths};
                                _ ->
                                    {error, {owners_approval_missing, <<"owner approval is missing; ask an owner to run `wot review`">>}}
                            end
                    end
            end;
        _ ->
            %% Engine is offline or change is missing/invalid; still enforce push policy
            %% for agent callers before delegating to engine error handling.
            PolicyRes = case whereis(wot_land) of
                Pid when is_pid(Pid) ->
                    wot_land:check_direct_land_policy(Repo, [], prepare_core_caller(CallerCtx));
                undefined ->
                    case is_agent_caller(CallerCtx) of
                        true -> {error, user_session_required};
                        false -> ok
                    end
            end,
            case PolicyRes of
                {error, _} = PolErr -> PolErr;
                ok -> {ok, []}
            end
    end.

check_direct_land_path_permissions(CallerCtx, Repo, ChangedPaths) ->
    UserId = maps:get(user_id, CallerCtx, <<>>),
    AclDenied = (UserId =/= <<"@brain">>) andalso lists:any(
        fun(P) -> not wot_auth:check_acl_write(Repo, UserId, P) end,
        ChangedPaths
    ),
    case AclDenied of
        true ->
            {error, acl_denied};
        false ->
            case is_agent_caller(CallerCtx) of
                false ->
                    ok;
                true ->
                    Grant = maps:get(grant, CallerCtx, #{}),
                    ServerProtected = wot_auth:repo_protected_paths(Repo),
                    ProtOrGrantDenied = lists:any(
                        fun(P) ->
                            wot_grant:is_protected_path(P, ServerProtected)
                                orelse (wot_grant:check_call(
                                    Grant,
                                    <<"commit">>,
                                    #{<<"repo">> => Repo, <<"edits">> => [#{<<"path">> => P}]}
                                ) =/= ok)
                        end,
                        ChangedPaths
                    ),
                    case ProtOrGrantDenied of
                        true -> {error, grant_denied};
                        false -> ok
                    end
            end
    end.

refresh_refs_after_direct_land(Repo, Seq, LandedRev) ->
    case ets:whereis(wot_ref_writer_heads) of
        undefined ->
            ok;
        Tab when is_integer(Seq), Seq > 0, LandedRev =/= <<>> ->
            try
                RevRaw = wot_ref:parse_blake3(LandedRev),
                ets:insert(Tab, {{Repo, <<"main">>}, {Seq, RevRaw}})
            catch
                _:_ -> ok
            end;
        _ ->
            ok
    end,
    case whereis(wot_ref_reg) of
        Pid when is_pid(Pid), Repo =/= <<>> ->
            _ = wot_ref:refresh(Repo, <<"main">>),
            ok;
        _ ->
            ok
    end.

list_open_repo_issue_nums(Repo) ->
    case whereis(wot_engine_port) of
        undefined ->
            [];
        Port ->
            Prefix = <<1:8, (byte_size(Repo)):16/big, Repo/binary>>,
            PfxLen = byte_size(Prefix),
            case wot_ref:engine_kv_scan(Port, <<"forge_items">>, Prefix, #{limit => 512}) of
                {ok, Rows, _} ->
                    lists:filtermap(
                        fun
                            ({Key, ValBin}) when byte_size(Key) =:= PfxLen + 8 ->
                                <<_:PfxLen/binary, Num:64/big>> = Key,
                                try wot_cbor:decode(ValBin) of
                                    #{0 := 0, 5 := St} when St =:= 0; St =:= 1 ->
                                        {true, Num};
                                    _ ->
                                        false
                                catch
                                    _:_ -> false
                                end;
                            (_) ->
                                false
                        end,
                        Rows
                    );
                _ ->
                    []
            end
    end.

emit_direct_land_closed_issues(Repo, ChangeId, Seq, OpenIssuesBefore) ->
    case whereis(wot_engine_port) of
        undefined ->
            ok;
        Port ->
            Prefix = <<1:8, (byte_size(Repo)):16/big, Repo/binary>>,
            ClosedByEngine = lists:filter(
                fun(Num) ->
                    Key = <<Prefix/binary, Num:64/big>>,
                    case wot_ref:engine_kv_get(Port, <<"forge_items">>, Key) of
                        {ok, ValBin} when is_binary(ValBin) ->
                            try wot_cbor:decode(ValBin) of
                                #{0 := 0, 5 := 2} -> true;
                                _ -> false
                            catch
                                _:_ -> false
                            end;
                        _ ->
                            false
                    end
                end,
                OpenIssuesBefore
            ),
            ExtraClosed = case call_engine_api(
                internal_brain_caller_ctx(),
                <<"forge_on_change_landed">>,
                #{
                    <<"repo">> => Repo,
                    <<"change_id">> => ChangeId,
                    <<"main_seq">> => Seq,
                    <<"landed_ns">> => erlang:system_time(nanosecond)
                },
                <<>>
            ) of
                {ok, #{<<"closed_issues">> := Nums}} when is_list(Nums) -> Nums;
                _ -> []
            end,
            lists:foreach(
                fun(Num) ->
                    _ = wot_events:emit(issue_updated, #{
                        repo => Repo,
                        num => Num,
                        status => <<"closed">>,
                        reason => <<"landed">>,
                        main_seq => Seq,
                        change_id => ChangeId,
                        affected_paths => []
                    })
                end,
                lists:usort(ClosedByEngine ++ ExtraClosed)
            ),
            ok
    end.

internal_brain_caller_ctx() ->
    NowNs = erlang:system_time(nanosecond),
    #{
        principal_kind => user,
        user_id => <<"@brain">>,
        user_name => <<"Wot Brain">>,
        user_email => <<"brain@wot.local">>,
        via => [],
        grant => wot_grant:full_user_grant(),
        expires_ns => NowNs + 60000000000,
        login_key_fp => <<0:256>>,
        login_ns => NowNs,
        hw_flags => 0
    }.

handle_ws_open(CallerCtx, Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_open_mock(CallerCtx, Args)
    end.

handle_ws_open_mock(_CallerCtx, Args) ->
    Repo = maps:get(<<"repo">>, Args, <<>>),
    BaseRev = maps:get(<<"base_rev">>, Args, <<>>),
    Paths = maps:get(<<"paths">>, Args, undefined),
    Grant = maps:get(<<"grant">>, Args, #{}),
    WsId = <<"ws_", (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(8))))/binary>>,
    MountPath = <<"/var/lib/wot-node/workspaces/", WsId/binary>>,
    Rec = #{
        <<"ws_id">> => WsId,
        <<"repo">> => Repo,
        <<"base_rev">> => BaseRev,
        <<"paths">> => Paths,
        <<"grant">> => Grant,
        <<"mount_path">> => MountPath,
        <<"sleeping">> => false,
        <<"mtime_map">> => #{}
    },
    ws_table_put(WsId, Rec),
    case is_list(Paths) of
        true -> _ = call_optional(wot_radar, update_workspace, [WsId, Repo, Paths]);
        false -> ok
    end,
    {ok, #{
        <<"ws_id">> => WsId,
        <<"mount_path">> => MountPath,
        <<"mtime_map">> => #{}
    }}.

handle_ws_snapshot(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_snapshot_mock(Args)
    end.

handle_ws_snapshot_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, _Rec}] ->
            SnapId = <<"snap_", (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(8))))/binary>>,
            {ok, #{<<"ws_id">> => WsId, <<"snapshot_id">> => SnapId, <<"entries">> => []}};
        [] ->
            {error, not_found}
    end.

handle_ws_usage(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_usage_mock(Args)
    end.

handle_ws_usage_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, _Rec}] ->
            {ok, #{<<"overlay_bytes">> => 0, <<"scratch_bytes">> => 0, <<"soft_exceeded">> => false}};
        [] ->
            {error, not_found}
    end.

handle_ws_sleep(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_sleep_mock(Args)
    end.

handle_ws_sleep_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, Rec}] ->
            ws_table_put(WsId, Rec#{<<"sleeping">> => true}),
            {ok, #{<<"ok">> => true}};
        [] ->
            {error, not_found}
    end.

handle_ws_wake(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_wake_mock(Args)
    end.

handle_ws_wake_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, Rec}] ->
            ws_table_put(WsId, Rec#{<<"sleeping">> => false}),
            {ok, #{<<"mount_path">> => maps:get(<<"mount_path">>, Rec)}};
        [] ->
            {error, not_found}
    end.

handle_ws_sync(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_sync_mock(Args)
    end.

handle_ws_sync_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    TargetRev = maps:get(<<"target_rev">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, Rec}] ->
            ws_table_put(WsId, Rec#{<<"base_rev">> => TargetRev}),
            {ok, #{<<"conflicts">> => []}};
        [] ->
            {error, not_found}
    end.

handle_ws_close(Args) ->
    case ws_mocks_enabled() of
        false -> {error, not_implemented};
        true -> handle_ws_close_mock(Args)
    end.

handle_ws_close_mock(Args) ->
    WsId = maps:get(<<"ws_id">>, Args, <<>>),
    case ets:lookup(?TAB_WS, WsId) of
        [{WsId, Rec}] ->
            Repo = maps:get(<<"repo">>, Rec, <<>>),
            _ = call_optional(wot_radar, update_workspace, [WsId, Repo, []]),
            ws_table_delete(WsId),
            {ok, #{<<"ok">> => true}};
        [] ->
            {ok, #{<<"ok">> => true}}
    end.

handle_sccache_get(_CallerCtx, Args) ->
    KeyHex = maps:get(<<"key_hex">>, Args, <<>>),
    DefaultRoot = <<"blake3:", (binary:copy(<<"0">>, 64))/binary>>,
    InputRoot = maps:get(<<"input_root">>, Args, DefaultRoot),
    Req0 = #{
        <<"op">> => <<"sccache_get">>,
        <<"key_hex">> => KeyHex,
        <<"input_root">> => InputRoot
    },
    Req1 = case maps:get(<<"repo">>, Args, undefined) of
        R when is_binary(R), R =/= <<>> -> Req0#{<<"repo">> => R};
        _ -> Req0
    end,
    Req2 = case maps:get(<<"input_root_prefix">>, Args, undefined) of
        Pfx when is_binary(Pfx) -> Req1#{<<"input_root_prefix">> => Pfx};
        _ -> Req1
    end,
    Req = case maps:get(<<"path_prefix">>, Args, undefined) of
        PPfx when is_binary(PPfx) -> Req2#{<<"path_prefix">> => PPfx};
        _ -> Req2
    end,
    count_cache_lookup(sccache, call_engine_raw(Req, <<>>)).

%% Emit `[wot, cache, lookup]` for a shared cache lookup and return its reply unchanged.
count_cache_lookup(Level, Reply) ->
    Result = case Reply of
        {ok, #{<<"hit">> := true}} -> hit;
        {ok, #{<<"hit">> := true}, _Payload} -> hit;
        {error, _} -> error;
        _ -> miss
    end,
    try
        telemetry:execute([wot, cache, lookup], #{count => 1}, #{level => Level, result => Result})
    catch
        _:_ -> ok
    end,
    Reply.

reassemble_inbound_payload(Args, Payload0, []) ->
    CleanArgs = maps:without([<<"stream_chunks">>, <<"bao_chunks">>], Args),
    case Payload0 of
        <<>> ->
            {ok, <<>>, CleanArgs};
        _ ->
            case unpack_header_payload_bytes(Args, Payload0) of
                {ok, Bin} -> {ok, Bin, CleanArgs};
                {error, _} = Err -> Err
            end
    end;
reassemble_inbound_payload(Args, Payload0, ExtraInFrames) ->
    FirstRes = case Payload0 of
        <<>> -> {ok, <<>>};
        _ -> unpack_header_payload_bytes(Args, Payload0)
    end,
    ExtraRes = [unpack_header_payload_bytes(H, P) || {H, P} <- ExtraInFrames],
    All = [FirstRes | ExtraRes],
    case lists:keyfind(error, 1, All) of
        {error, _} = Err ->
            Err;
        false ->
            EffectivePayload = iolist_to_binary([B || {ok, B} <- All]),
            CleanArgs = maps:without([<<"stream_chunks">>, <<"bao_chunks">>], Args),
            {ok, EffectivePayload, CleanArgs}
    end.

handle_sync_push(CallerCtx, Args, Payload0, ExtraInFrames) ->
    case reassemble_inbound_payload(Args, Payload0, ExtraInFrames) of
        {error, _} = Err ->
            Err;
        {ok, EffectivePayload, CleanArgs0} ->
            PackFlag = maps:get(<<"pack_stream">>, CleanArgs0, undefined),
            CleanArgs1 = case is_boolean(PackFlag) of
                true -> CleanArgs0#{<<"pack_stream">> => []};
                false -> CleanArgs0
            end,
            CleanArgs = CleanArgs1#{
                <<"rebase_onto_main">> => maps:get(<<"rebase_onto_main">>, CleanArgs1, true)
            },
            call_engine_api(CallerCtx, <<"sync_push">>, CleanArgs, EffectivePayload)
    end.

handle_sync_pull(CallerCtx, Args) ->
    case call_engine_api(CallerCtx, <<"sync_pull">>, Args, <<>>) of
        {ok, Data, FirstPayload} when is_map(Data), is_binary(FirstPayload) ->
            build_sync_pull_reply(Data, FirstPayload);
        {ok, Data, ExtraFrames} when is_map(Data), is_list(ExtraFrames) ->
            Combined = iolist_to_binary([P || {_, P} <- ExtraFrames]),
            build_sync_pull_reply(Data, Combined);
        {ok, Data} when is_map(Data) ->
            PackBin = case maps:get(<<"pack_stream">>, Data, []) of
                L when is_list(L), L =/= [] -> list_to_binary(L);
                B when is_binary(B) -> B;
                _ -> <<>>
            end,
            build_sync_pull_reply(Data, PackBin);
        Err ->
            Err
    end.

build_sync_pull_reply(Data, PackBin) ->
    Chunks = split_max_chunks(PackBin, ?MAX_INLINE_COMMIT_PAYLOAD),
    ChunkFrames = [
        {#{<<"chunk_idx">> => Idx, <<"encoding">> => <<"raw">>}, Chunk}
        || {Idx, Chunk} <- lists:zip(lists:seq(0, length(Chunks) - 1), Chunks)
    ],
    CleanData = Data#{
        <<"objects">> => [],
        <<"pack_stream">> => [],
        <<"stream_chunks">> => length(ChunkFrames)
    },
    case ChunkFrames of
        [] -> {ok, CleanData};
        _ -> {ok, CleanData, ChunkFrames}
    end.

split_max_chunks(<<>>, _MaxBytes) ->
    [];
split_max_chunks(Bin, MaxBytes) when byte_size(Bin) =< MaxBytes ->
    [Bin];
split_max_chunks(Bin, MaxBytes) ->
    <<Chunk:MaxBytes/binary, Rest/binary>> = Bin,
    [Chunk | split_max_chunks(Rest, MaxBytes)].

maybe_add_caller_principal(CallerCtx, Req) ->
    case maps:get(principal_kind, CallerCtx, user) of
        machine ->
            Req;
        _ ->
            Req#{<<"caller_principal">> => wot_auth:caller_principal_json(CallerCtx)}
    end.

%%--------------------------------------------------------------------
%% `wot-engine` Port Calls, Derive Fence & Event Helpers
%%--------------------------------------------------------------------

call_engine_api(CallerCtx0, Method, Args, Payload) ->
    case whereis(wot_engine_port) of
        undefined ->
            {error, brain_unreachable};
        Port ->
            CallerCtx = apply_repo_acls_to_grant(CallerCtx0, Method, Args),
            Req = #{
                <<"op">> => <<"api_call">>,
                <<"method">> => Method,
                <<"caller_principal">> => wot_auth:caller_principal_json(CallerCtx),
                <<"args">> => Args
            },
            case call_engine_api_transport(Port, Method, Req, Payload, 30000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, <<>>, []} ->
                    {ok, enrich_engine_reply(Method, Args, Data)};
                {ok, #{<<"ok">> := true, <<"data">> := Data}, FirstPayload, []} ->
                    {ok, enrich_engine_reply(Method, Args, Data), FirstPayload};
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _FirstPayload, ExtraFrames} ->
                    {ok, enrich_engine_reply(Method, Args, Data), ExtraFrames};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, Err};
                {error, _} = Err ->
                    Err
            end
    end.

-spec call_engine_api_transport(pid(), binary(), map(), binary(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {error, term()}.
call_engine_api_transport(Port, Method, Req, Payload, TimeoutMs) ->
    UseReadPlane = (Payload =:= <<>>)
        andalso (os:type() =/= {win32, nt})
        andalso is_read_plane_eligible_method(Method),
    case UseReadPlane of
        false ->
            wot_port:call_chunked(Port, Req, Payload, TimeoutMs);
        true ->
            case wot_port:read_sock_path() of
                SockPath when is_list(SockPath), SockPath =/= "" ->
                    case call_read_sock(SockPath, Method, Req, TimeoutMs) of
                        {fallback, _Reason} ->
                            wot_port:call(Port, Req, Payload, TimeoutMs);
                        Result ->
                            Result
                    end;
                _ ->
                    wot_port:call(Port, Req, Payload, TimeoutMs)
            end
    end.

-spec is_read_plane_eligible_method(binary()) -> boolean().
is_read_plane_eligible_method(<<"read">>) -> true;
is_read_plane_eligible_method(<<"list">>) -> true;
is_read_plane_eligible_method(<<"stat">>) -> true;
is_read_plane_eligible_method(<<"show">>) -> true;
is_read_plane_eligible_method(<<"diff">>) -> true;
is_read_plane_eligible_method(<<"log">>) -> true;
is_read_plane_eligible_method(<<"blame">>) -> true;
is_read_plane_eligible_method(<<"merge_base">>) -> true;
is_read_plane_eligible_method(<<"search">>) -> true;
is_read_plane_eligible_method(<<"symbols">>) -> true;
is_read_plane_eligible_method(<<"status">>) -> true;
is_read_plane_eligible_method(<<"findings">>) -> true;
is_read_plane_eligible_method(<<"comments">>) -> true;
is_read_plane_eligible_method(<<"thread_list">>) -> true;
is_read_plane_eligible_method(<<"thread_get">>) -> true;
is_read_plane_eligible_method(<<"attachment_info">>) -> true;
is_read_plane_eligible_method(<<"radar">>) -> true;
is_read_plane_eligible_method(<<"resolve_prefix">>) -> true;
is_read_plane_eligible_method(<<"export_name_list">>) -> true;
is_read_plane_eligible_method(<<"map">>) -> true;
is_read_plane_eligible_method(<<"impact">>) -> true;
is_read_plane_eligible_method(_) -> false.

-spec call_read_sock(string(), binary(), map(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {fallback, term()} | {error, term()}.
call_read_sock(SockPath, Method, Req, TimeoutMs) ->
    ReqId = new_read_req_id(),
    NormReq = Req#{<<"v">> => ?WIRE_VERSION, <<"req_id">> => ReqId},
    try wot_frame:encode(NormReq, <<>>) of
        FrameBin ->
            case checkout_read_sock(SockPath) of
                {ok, ReusedSock} ->
                    case exchange_read_frames(ReusedSock, SockPath, Method, ReqId, FrameBin, TimeoutMs) of
                        {retry_fresh, _StaleErr} ->
                            call_fresh_read_sock(SockPath, Method, ReqId, FrameBin, TimeoutMs);
                        Done ->
                            Done
                    end;
                empty ->
                    call_fresh_read_sock(SockPath, Method, ReqId, FrameBin, TimeoutMs)
            end
    catch
        error:Reason ->
            {error, Reason}
    end.

-spec call_fresh_read_sock(string(), binary(), binary(), binary(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {fallback, term()} | {error, term()}.
call_fresh_read_sock(SockPath, Method, ReqId, FrameBin, TimeoutMs) ->
    ConnTimeout = min(TimeoutMs, 5000),
    case gen_tcp:connect({local, SockPath}, 0, [binary, {active, false}, {packet, raw}], ConnTimeout) of
        {ok, Sock} ->
            case exchange_read_frames(Sock, SockPath, Method, ReqId, FrameBin, TimeoutMs) of
                {retry_fresh, Err} ->
                    {error, Err};
                Done ->
                    Done
            end;
        {error, timeout} ->
            {error, timeout};
        {error, ConnErr} ->
            {fallback, ConnErr}
    end.

-spec checkout_read_sock(string()) -> {ok, gen_tcp:socket()} | empty.
checkout_read_sock(SockPath) ->
    case whereis(?MODULE) of
        Pid when is_pid(Pid), Pid =/= self() ->
            try gen_server:call(Pid, {checkout_read_sock, SockPath}, 5000) of
                {ok, Sock} -> {ok, Sock};
                empty -> empty
            catch
                _:_ -> empty
            end;
        _ ->
            empty
    end.

-spec checkin_read_sock(string(), gen_tcp:socket()) -> ok.
checkin_read_sock(SockPath, Sock) ->
    case whereis(?MODULE) of
        Pid when is_pid(Pid) ->
            case gen_tcp:controlling_process(Sock, Pid) of
                ok ->
                    gen_server:cast(Pid, {checkin_read_sock, SockPath, Sock});
                {error, _} ->
                    _ = gen_tcp:close(Sock),
                    ok
            end;
        undefined ->
            _ = gen_tcp:close(Sock),
            ok
    end.

-spec exchange_read_frames(gen_tcp:socket(), string(), binary(), binary(), binary(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {retry_fresh, term()} | {error, term()}.
exchange_read_frames(Sock, SockPath, Method, ReqId, FrameBin, TimeoutMs) ->
    DeadlineMs = erlang:monotonic_time(millisecond) + TimeoutMs,
    _ = inet:setopts(Sock, [{send_timeout, TimeoutMs}, {send_timeout_close, true}]),
    case gen_tcp:send(Sock, FrameBin) of
        {error, SendErr} ->
            _ = gen_tcp:close(Sock),
            {retry_fresh, SendErr};
        ok ->
            case recv_read_frame(Sock, <<>>, DeadlineMs, true) of
                {initial_recv_error, RecvErr} ->
                    _ = gen_tcp:close(Sock),
                    {retry_fresh, RecvErr};
                {error, Err} ->
                    _ = gen_tcp:close(Sock),
                    {error, Err};
                {ok, FirstHdr, FirstPayload, Rest0} ->
                    case maps:get(<<"req_id">>, FirstHdr, undefined) of
                        ReqId ->
                            ExtraCount = expected_read_extra_frames(Method, FirstHdr),
                            case recv_extra_read_frames(Sock, ExtraCount, ReqId, Rest0, DeadlineMs, []) of
                                {ok, ExtraFrames, <<>>} ->
                                    checkin_read_sock(SockPath, Sock),
                                    {ok, FirstHdr, FirstPayload, ExtraFrames};
                                {ok, ExtraFrames, _NonEmptyTail} ->
                                    _ = gen_tcp:close(Sock),
                                    {ok, FirstHdr, FirstPayload, ExtraFrames};
                                {error, ExtraErr} ->
                                    _ = gen_tcp:close(Sock),
                                    {error, ExtraErr}
                            end;
                        OtherId ->
                            _ = gen_tcp:close(Sock),
                            {error, {req_id_mismatch, OtherId}}
                    end
            end
    end.

-spec recv_read_frame(gen_tcp:socket(), binary(), integer(), boolean()) ->
    {ok, map(), binary(), binary()} | {initial_recv_error, term()} | {error, term()}.
recv_read_frame(Sock, Buf, DeadlineMs, IsInitial) ->
    case wot_frame:decode_prefix(Buf) of
        {ok, {HdrMap, Payload}, Rest} ->
            {ok, HdrMap, Payload, Rest};
        {error, FrameErr} ->
            {error, {frame_error, FrameErr}};
        {more, _Need} ->
            RemMs = max(0, DeadlineMs - erlang:monotonic_time(millisecond)),
            case gen_tcp:recv(Sock, 0, RemMs) of
                {ok, Chunk} ->
                    Buf1 = case Buf of
                        <<>> -> Chunk;
                        _ -> <<Buf/binary, Chunk/binary>>
                    end,
                    recv_read_frame(Sock, Buf1, DeadlineMs, false);
                {error, RecvErr} when IsInitial, Buf =:= <<>>, RecvErr =/= timeout ->
                    {initial_recv_error, RecvErr};
                {error, RecvErr} ->
                    {error, RecvErr}
            end
    end.

-spec recv_extra_read_frames(
    gen_tcp:socket(),
    non_neg_integer(),
    binary(),
    binary(),
    integer(),
    [{map(), binary()}]
) -> {ok, [{map(), binary()}], binary()} | {error, term()}.
recv_extra_read_frames(_Sock, 0, _ReqId, Rest, _DeadlineMs, Acc) ->
    {ok, lists:reverse(Acc), Rest};
recv_extra_read_frames(Sock, Remaining, ReqId, Buf, DeadlineMs, Acc) ->
    case recv_read_frame(Sock, Buf, DeadlineMs, false) of
        {ok, HdrMap, Payload, Rest} ->
            case maps:get(<<"req_id">>, HdrMap, undefined) of
                ReqId ->
                    recv_extra_read_frames(Sock, Remaining - 1, ReqId, Rest, DeadlineMs, [{HdrMap, Payload} | Acc]);
                OtherId ->
                    {error, {req_id_mismatch, OtherId}}
            end;
        {initial_recv_error, Err} ->
            {error, Err};
        {error, Err} ->
            {error, Err}
    end.

-spec expected_read_extra_frames(binary(), map()) -> non_neg_integer().
expected_read_extra_frames(<<"read">>, #{<<"ok">> := true, <<"data">> := Data}) when is_map(Data) ->
    case maps:get(<<"chunks">>, Data, 0) of
        N when is_integer(N), N > 0 -> N;
        _ -> 0
    end;
expected_read_extra_frames(_Method, _HdrMap) ->
    0.

-spec new_read_req_id() -> binary().
new_read_req_id() ->
    U = erlang:unique_integer([positive, monotonic]),
    T = erlang:system_time(microsecond),
    iolist_to_binary(io_lib:format("rreq-~b-~b", [T, U])).

%% Narrow `CallerCtx.grant` using `acls.toml` rules so `wot-engine` pre-filters
%% unreadable paths BEFORE search counting, ranking, or truncation (§6, §9.1).
apply_repo_acls_to_grant(CallerCtx, Method, Args)
  when is_map(CallerCtx),
       (Method =:= <<"search">> orelse Method =:= <<"list">> orelse Method =:= <<"log">>
        orelse Method =:= <<"build">> orelse Method =:= <<"diff">> orelse Method =:= <<"show">>
        orelse Method =:= <<"blame">> orelse Method =:= <<"findings">>
        orelse Method =:= <<"symbols">> orelse Method =:= <<"symbols_ingest">>
        orelse Method =:= <<"map">> orelse Method =:= <<"impact">>
        orelse Method =:= <<"radar">>
        orelse Method =:= <<"read">> orelse Method =:= <<"stat">>
        orelse Method =:= <<"sync_pull">> orelse Method =:= <<"comments">>
        orelse Method =:= <<"status">> orelse Method =:= <<"land">>
        orelse Method =:= <<"submit">> orelse Method =:= <<"merge_base">>
        orelse Method =:= <<"resolve_prefix">> orelse Method =:= <<"export_name_list">>
        orelse Method =:= <<"thread_create">> orelse Method =:= <<"thread_list">>
        orelse Method =:= <<"thread_get">> orelse Method =:= <<"thread_edit">>
        orelse Method =:= <<"thread_post_create">> orelse Method =:= <<"thread_link_change">>
        orelse Method =:= <<"thread_close">> orelse Method =:= <<"thread_reopen">>
        orelse Method =:= <<"thread_promote">> orelse Method =:= <<"thread_accept_answer">>
        orelse Method =:= <<"thread_lock">> orelse Method =:= <<"attachment_stage">>
        orelse Method =:= <<"attachment_upload_init">> orelse Method =:= <<"attachment_upload_chunk">>
        orelse Method =:= <<"attachment_upload_finish">>
        orelse Method =:= <<"attachment_info">>
        orelse Method =:= <<"attachment_s3_stage">>
        orelse Method =:= <<"attachment_s3_complete">>
        orelse Method =:= <<"attachment_s3_read_meta">>) ->
    Repo = maps:get(<<"repo">>, Args, undefined),
    UserId = maps:get(user_id, CallerCtx, undefined),
    case {Repo, UserId} of
        {R, U} when is_binary(R), R =/= <<>>, is_binary(U) ->
            AclsMap = wot_auth:get_acls_map(),
            ReposMap = maps:get(<<"repos">>, AclsMap, #{}),
            case maps:find(R, ReposMap) of
                {ok, #{<<"rules">> := Rules}} when is_list(Rules), Rules =/= [] ->
                    narrow_grant_by_acl_rules(CallerCtx, R, U, Rules);
                _ ->
                    CallerCtx
            end;
        _ ->
            CallerCtx
    end;
apply_repo_acls_to_grant(CallerCtx, _Method, _Args) ->
    CallerCtx.

narrow_grant_by_acl_rules(CallerCtx, Repo, UserId, Rules) ->
    Prefixes = [trim_slashes_bin(maps:get(<<"path_prefix">>, Rule, <<>>)) || Rule <- Rules],
    Readable = [P || P <- Prefixes, wot_auth:check_acl_read(Repo, UserId, P)],
    Denied = [
        P || P <- Prefixes,
        not wot_auth:check_acl_read(Repo, UserId, P),
        (P =/= <<>> orelse Readable =:= [])
    ],
    Grant0 = maps:get(grant, CallerCtx, wot_grant:full_user_grant()),
    Deny0 = maps:get(deny, Grant0, []),
    Grant1 = Grant0#{deny => lists:usort(Deny0 ++ Denied)},
    UnlistedAllowed = wot_auth:check_acl_read(Repo, UserId, <<"__acl_unlisted_probe__">>),
    Grant2 = case UnlistedAllowed of
        true ->
            Grant1;
        false ->
            CurRo = maps:get(ro, Grant1, [<<>>]),
            CurRw = maps:get(rw, Grant1, []),
            NewRo = intersect_prefix_lists(CurRo ++ CurRw, Readable),
            NewRw = intersect_prefix_lists(CurRw, Readable),
            Grant1#{ro => NewRo, rw => NewRw}
    end,
    CallerCtx#{grant => Grant2}.

intersect_prefix_lists(ListA, ListB) ->
    Pairs = [
        case prefix_covers_one(A, B) of
            true -> B;
            false ->
                case prefix_covers_one(B, A) of
                    true -> A;
                    false -> skip
                end
        end
        || A <- ListA, B <- ListB
    ],
    lists:usort([X || X <- Pairs, X =/= skip]).

prefix_covers_one(<<>>, _) -> true;
prefix_covers_one(A, A) -> true;
prefix_covers_one(A, B) ->
    AS = byte_size(A),
    byte_size(B) > AS andalso binary:part(B, 0, AS + 1) =:= <<A/binary, "/">>.

trim_slashes_bin(<<>>) -> <<>>;
trim_slashes_bin(<<"/", Rest/binary>>) -> trim_slashes_bin(Rest);
trim_slashes_bin(Bin) ->
    S = byte_size(Bin),
    case binary:at(Bin, S - 1) of
        $/ -> trim_slashes_bin(binary:part(Bin, 0, S - 1));
        _ -> Bin
    end.

check_handoff_target_acls(CallerCtx, Repo, ChangeId, Target) ->
    case resolve_handoff_target_user_id(Target) of
        {error, _} = Err ->
            Err;
        {ok, <<"@brain">>} ->
            {error, acl_denied};
        {ok, TargetUid} ->
            case wot_auth:has_repo_access(Repo, TargetUid) of
                false ->
                    {error, acl_denied};
                true ->
                    case call_engine_api(CallerCtx, <<"status">>, #{<<"repo">> => Repo, <<"change_id">> => ChangeId}, <<>>) of
                        {ok, StatusMap} when is_map(StatusMap) ->
                            case maps:get(<<"rev_id">>, StatusMap, maps:get(<<"head_rev">>, StatusMap, undefined)) of
                                RevId when is_binary(RevId), RevId =/= <<>> ->
                                    case call_engine_api(CallerCtx, <<"show">>, #{<<"repo">> => Repo, <<"rev">> => RevId}, <<>>) of
                                        {ok, ShowData} when is_map(ShowData) ->
                                            Paths = extract_show_paths(ShowData),
                                            Denied = lists:any(
                                                fun(P) ->
                                                    (not wot_auth:check_acl_read(Repo, TargetUid, P)) orelse
                                                        (not wot_auth:check_acl_write(Repo, TargetUid, P))
                                                end,
                                                Paths
                                            ),
                                            case Denied of
                                                true -> {error, acl_denied};
                                                false -> ok
                                            end;
                                        _ ->
                                            {error, acl_denied}
                                    end;
                                _ ->
                                    {error, acl_denied}
                            end;
                        _ ->
                            {error, acl_denied}
                    end
            end
    end.

resolve_handoff_target_user_id(<<"user:", Uid/binary>>) when Uid =/= <<>> ->
    {ok, Uid};
resolve_handoff_target_user_id(<<"session:", _/binary>> = SessionTarget) ->
    Parts = binary:split(SessionTarget, <<"<user:">>),
    case Parts of
        [_, Uid] when Uid =/= <<>> -> {ok, Uid};
        _ -> {error, acl_denied}
    end;
resolve_handoff_target_user_id(<<"token:", Tok/binary>>) ->
    case wot_auth:authenticate_unix_token(Tok) of
        {ok, #{user_id := Uid}} when is_binary(Uid), Uid =/= <<>> -> {ok, Uid};
        _ -> {error, acl_denied}
    end;
resolve_handoff_target_user_id(Uid) when is_binary(Uid), Uid =/= <<>> ->
    {ok, Uid};
resolve_handoff_target_user_id(_) ->
    {error, acl_denied}.

verify_trusted_bundle_signature(<<"GRVBNDL1", Mlen:32/big, Rest/binary>>)
  when byte_size(Rest) >= Mlen + 2 ->
    <<ManifestBytes:Mlen/binary, Slen:16/big, Rest2/binary>> = Rest,
    case byte_size(Rest2) >= Slen of
        true ->
            <<SigBytes:Slen/binary, _/binary>> = Rest2,
            case byte_size(SigBytes) =:= 64 of
                true ->
                    try wot_cbor:decode(ManifestBytes) of
                        #{0 := SourceBrainId} when is_binary(SourceBrainId) ->
                            Trusted = load_trusted_bundle_brains(),
                            case lists:keyfind(SourceBrainId, 1, Trusted) of
                                {SourceBrainId, Pub32} ->
                                    Msg = <<"wot-bundle-v1", ManifestBytes/binary>>,
                                    crypto:verify(eddsa, none, Msg, SigBytes, [Pub32, ed25519]);
                                false ->
                                    false
                            end;
                        _ ->
                            false
                    catch
                        _:_ -> false
                    end;
                false ->
                    false
            end;
        false ->
            false
    end;
verify_trusted_bundle_signature(_) ->
    false.

load_trusted_bundle_brains() ->
    RawList = case application:get_env(wot_api, trusted_bundle_brains) of
        {ok, L} when is_list(L) -> L;
        _ ->
            case application:get_env(wot_core, trusted_bundle_brains) of
                {ok, L2} when is_list(L2) -> L2;
                _ -> read_trusted_brains_from_toml()
            end
    end,
    lists:filtermap(fun parse_trusted_brain_entry/1, RawList).

read_trusted_brains_from_toml() ->
    CfgPath = case application:get_env(wot_api, config_path) of
        {ok, P1} when P1 =/= undefined -> P1;
        _ -> application:get_env(wot_core, config_path, "config/wotd.toml")
    end,
    case tomerl:read_file(CfgPath) of
        {ok, #{<<"server">> := #{<<"trusted_bundle_brains">> := List}}} when is_list(List) -> List;
        _ -> []
    end.

parse_trusted_brain_entry({BrainId, Pub}) ->
    case parse_pubkey32(Pub) of
        {ok, P32} -> {true, {to_bin(BrainId), P32}};
        error -> false
    end;
parse_trusted_brain_entry(Entry) ->
    Bin = to_bin(Entry),
    case binary:split(Bin, <<":">>) of
        [BrainId, HexPub] ->
            case parse_pubkey32(HexPub) of
                {ok, P32} -> {true, {BrainId, P32}};
                error -> false
            end;
        _ ->
            false
    end.

parse_pubkey32(B) when is_binary(B), byte_size(B) =:= 32 -> {ok, B};
parse_pubkey32(Hex) when is_binary(Hex), byte_size(Hex) =:= 64 ->
    try {ok, binary:decode_hex(Hex)}
    catch _:_ -> error
    end;
parse_pubkey32(S) when is_list(S) -> parse_pubkey32(list_to_binary(S));
parse_pubkey32(_) -> error.

mark_bundle_changes_verified(Repo, Changes) ->
    lists:map(
        fun(C) ->
            CidStr = maps:get(<<"change_id">>, C, <<>>),
            _ = update_change_meta_verified(Repo, CidStr),
            case maps:get(<<"imported_from">>, C, undefined) of
                Imp when is_map(Imp) ->
                    C#{<<"imported_from">> => Imp#{<<"verified">> => true}};
                _ ->
                    C
            end
        end,
        Changes
    ).

update_change_meta_verified(Repo, CidStr) ->
    try
        Clean = binary:replace(to_bin(CidStr), <<"-">>, <<>>, [global]),
        Cid16 = binary:decode_hex(Clean),
        Key = wot_ref:change_meta_key(Repo, Cid16),
        case wot_ref:engine_kv_get(<<"change_meta">>, Key) of
            {ok, ValBin} when is_binary(ValBin) ->
                Meta = wot_cbor:decode(ValBin),
                case maps:find(6, Meta) of
                    {ok, ImpMap} when is_map(ImpMap) ->
                        Meta1 = Meta#{6 => ImpMap#{2 => true}},
                        _ = wot_ref:engine_kv_put(<<"change_meta">>, Key, wot_cbor:encode(Meta1)),
                        ok;
                    _ -> ok
                end;
            _ -> ok
        end
    catch
        _:_ -> ok
    end.

call_engine_raw(ReqMap, Payload) ->
    case whereis(wot_engine_port) of
        undefined ->
            {error, brain_unreachable};
        Port ->
            case wot_port:call(Port, ReqMap, Payload, 30000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, <<>>, []} ->
                    {ok, Data};
                {ok, #{<<"ok">> := true, <<"data">> := Data}, FirstPayload, []} ->
                    {ok, Data, FirstPayload};
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _FirstPayload, Extra} ->
                    {ok, Data, Extra};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, Err};
                {error, _} = Err ->
                    Err
            end
    end.

-spec maybe_derive_fence(map()) -> ok.
maybe_derive_fence(Args) ->
    case {whereis(wot_derive), maps:get(<<"repo">>, Args, undefined)} of
        {Pid, Repo} when is_pid(Pid), is_binary(Repo), Repo =/= <<>> ->
            TimeoutMs = application:get_env(wot_core, derive_fence_timeout_ms, 250),
            case classify_derive_fence_at(maps:get(<<"at">>, Args, undefined)) of
                {seq, Seq} ->
                    run_bounded_fence(TimeoutMs, fun() ->
                        _ = wot_derive:fence(Repo, Seq, TimeoutMs),
                        ok
                    end);
                main_tip ->
                    run_bounded_fence(TimeoutMs, fun() ->
                        case resolve_main_tip_seq(Repo) of
                            TipSeq when TipSeq > 0 ->
                                _ = wot_derive:fence(Repo, TipSeq, TimeoutMs),
                                ok;
                            0 ->
                                ok
                        end
                    end);
                none ->
                    ok
            end;
        _ ->
            ok
    end.

-spec classify_derive_fence_at(term()) -> {seq, pos_integer()} | main_tip | none.
classify_derive_fence_at(undefined) ->
    main_tip;
classify_derive_fence_at(null) ->
    main_tip;
classify_derive_fence_at(<<"main@tip">>) ->
    main_tip;
classify_derive_fence_at(<<"main">>) ->
    main_tip;
classify_derive_fence_at(<<"@">>) ->
    main_tip;
classify_derive_fence_at(<<"ws:", _/binary>>) ->
    main_tip;
classify_derive_fence_at(<<"main@", SeqBin/binary>>) ->
    case string:to_integer(SeqBin) of
        {Seq, <<>>} when is_integer(Seq), Seq > 0 ->
            {seq, Seq};
        _ ->
            none
    end;
classify_derive_fence_at(_) ->
    none.

-spec resolve_main_tip_seq(binary()) -> non_neg_integer().
resolve_main_tip_seq(Repo) ->
    case whereis(wot_ref_reg) of
        Pid when is_pid(Pid) ->
            case wot_ref:head(Repo, <<"main">>) of
                {ok, #{seq := Seq}} when is_integer(Seq), Seq >= 0 ->
                    Seq;
                {ok, #{<<"seq">> := Seq}} when is_integer(Seq), Seq >= 0 ->
                    Seq;
                _ ->
                    0
            end;
        undefined ->
            case whereis(wot_engine_port) of
                EPid when is_pid(EPid) ->
                    read_main_seq_from_engine_kv(EPid, Repo);
                undefined ->
                    0
            end
    end.

-spec read_main_seq_from_engine_kv(pid(), binary()) -> non_neg_integer().
read_main_seq_from_engine_kv(EPid, Repo) ->
    Key = wot_ref:ref_heads_key(Repo, <<"main">>),
    case wot_ref:engine_kv_get(EPid, <<"ref_heads">>, Key) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_cbor:decode(ValBin) of
                #{1 := Seq} when is_integer(Seq), Seq >= 0 -> Seq;
                _ -> 0
            catch
                _:_ -> 0
            end;
        _ ->
            0
    end.

-spec run_bounded_fence(non_neg_integer(), fun(() -> ok)) -> ok.
run_bounded_fence(TimeoutMs, Fun) ->
    BoundMs = TimeoutMs + 150,
    {Pid, MRef} = spawn_monitor(fun() -> Fun() end),
    receive
        {'DOWN', MRef, process, Pid, _Reason} ->
            ok
    after BoundMs ->
        erlang:demonitor(MRef, [flush]),
        ok
    end.

maybe_emit_submit_event(CallerCtx, Repo, ChangeId, ExpRev, {ok, Data}) when is_map(Data) ->
    case maps:get(<<"main_seq">>, Data, maps:get(main_seq, Data, undefined)) of
        Seq when is_integer(Seq), Seq > 0 ->
            RevId = maps:get(<<"rev_id">>, Data, ExpRev),
            Ev0 = #{
                repo => Repo,
                change_id => ChangeId,
                revision_id => RevId,
                main_seq => Seq
            },
            Ev1 = maybe_put_affected_paths(Ev0, resolve_change_affected_paths(CallerCtx, Repo, RevId)),
            _ = wot_events:emit(change_landed, Ev1),
            ok;
        _ ->
            ok
    end;
maybe_emit_submit_event(CallerCtx, Repo, ChangeId, ExpRev, {error, Err}) ->
    {Code, _Msg} = error_to_wire(Err),
    Paths = resolve_change_affected_paths(CallerCtx, Repo, ExpRev),
    case Code of
        <<"check_failed">> ->
            Ev1 = maybe_put_affected_paths(#{repo => Repo, change_id => ChangeId, revision_id => ExpRev}, Paths),
            _ = wot_events:emit(change_failed_check, Ev1),
            ok;
        <<"owners_approval_missing">> ->
            Ev1 = maybe_put_affected_paths(#{repo => Repo, change_id => ChangeId}, Paths),
            _ = wot_events:emit(approval_requested, Ev1),
            ok;
        _ ->
            ok
    end;
maybe_emit_submit_event(_, _, _, _, _) ->
    ok.

maybe_emit_commit_conflict_event(Args, Data) ->
    case maps:get(<<"conflicts">>, Data, []) of
        [_ | _] = Paths ->
            _ = wot_events:emit(change_conflicted, #{
                repo => maps:get(<<"repo">>, Args, <<>>),
                change_id => maps:get(<<"change_id">>, Data, <<>>),
                revision_id => maps:get(<<"rev_id">>, Data, <<>>),
                paths => Paths,
                affected_paths => Paths
            }),
            ok;
        _ ->
            ok
    end.

%% Prepare `CallerCtx` for `wot_core` (`wot_change` / `wot_land` / `wot_gc`) so
%% `grant.cli_allow = all` is converted to `undefined` (preventing `case_clause` in `wot_change`).
prepare_core_caller(#{grant := Grant} = Ctx) when is_map(Grant) ->
    Grant1 = case maps:get(cli_allow, Grant, undefined) of
        all -> maps:remove(cli_allow, Grant);
        _ -> Grant
    end,
    Ctx#{grant => Grant1};
prepare_core_caller(Ctx) ->
    Ctx.

%%--------------------------------------------------------------------
%% Wire Envelope Packing & Error Mapping (§21.1–21.2)
%%--------------------------------------------------------------------

extract_wire_args(<<"api_call">>, HeaderMap) ->
    case maps:get(<<"args">>, HeaderMap, #{}) of
        M when is_map(M) -> M;
        _ -> #{}
    end;
extract_wire_args(_OpBin, HeaderMap) ->
    case maps:get(<<"args">>, HeaderMap, undefined) of
        M when is_map(M), not is_map_key(<<"action">>, HeaderMap) ->
            maps:merge(maps:without([<<"v">>, <<"req_id">>, <<"op">>, <<"token">>, <<"args">>], HeaderMap), M);
        _ ->
            maps:without([<<"v">>, <<"req_id">>, <<"op">>, <<"token">>], HeaderMap)
    end.

resolve_wire_caller(ConnCaller, Transport, OpBin, HeaderMap)
  when OpBin =:= <<"auth_challenge">>; OpBin =:= <<"auth_verify">> ->
    case maps:get(<<"token">>, HeaderMap, undefined) of
        Tok when is_binary(Tok), byte_size(Tok) > 0 ->
            case wot_auth:check_no_agent_token(Tok) of
                ok ->
                    AuthFun = case Transport of
                        unix -> fun wot_auth:authenticate_unix_token/1;
                        tls -> fun wot_auth:authenticate_token/1
                    end,
                    case AuthFun(Tok) of
                        {ok, Ctx} -> {ok, Ctx};
                        _ -> {ok, ConnCaller}
                    end;
                {error, _} = AgentErr ->
                    AgentErr
            end;
        _ ->
            {ok, ConnCaller}
    end;
resolve_wire_caller(ConnCaller, _Transport, <<"web_login_redeem">>, HeaderMap) ->
    case maps:get(<<"token">>, HeaderMap, undefined) of
        Tok when is_binary(Tok), byte_size(Tok) > 0 ->
            case wot_auth:check_no_agent_token(Tok) of
                ok -> {ok, ConnCaller};
                {error, _} = AgentErr -> AgentErr
            end;
        _ ->
            {ok, ConnCaller}
    end;
resolve_wire_caller(ConnCaller, Transport, OpBin, _HeaderMap)
  when OpBin =:= <<"webauthn_cred_get">>;
       OpBin =:= <<"webauthn_cred_update_sign_count">>;
       OpBin =:= <<"webauthn_session_mint">> ->
    AllowGateway = (Transport =:= unix) orelse is_active_gateway_machine(ConnCaller),
    case AllowGateway of
        true -> {ok, #{principal_kind => web_gateway, via_gateway => true}};
        false -> {error, unauthenticated}
    end;
resolve_wire_caller(ConnCaller, Transport, <<"webauthn_cred_revoke">>, HeaderMap) ->
    case maps:get(<<"token">>, HeaderMap, undefined) of
        Tok when is_binary(Tok), byte_size(Tok) > 0 ->
            resolve_wire_token_caller(ConnCaller, Transport, HeaderMap, Tok);
        _ ->
            AllowGateway = (Transport =:= unix) orelse is_active_gateway_machine(ConnCaller),
            case AllowGateway of
                true -> {ok, #{principal_kind => web_gateway, via_gateway => true}};
                false -> {error, unauthenticated}
            end
    end;
resolve_wire_caller(ConnCaller, Transport, _OpBin, HeaderMap) ->
    case maps:get(<<"token">>, HeaderMap, undefined) of
        Tok when is_binary(Tok), byte_size(Tok) > 0 ->
            resolve_wire_token_caller(ConnCaller, Transport, HeaderMap, Tok);
        _ when is_map(ConnCaller) ->
            case maps:get(principal_kind, ConnCaller, undefined) of
                machine ->
                    case is_active_gateway_machine(ConnCaller) of
                        true -> {ok, ConnCaller};
                        false -> {error, unauthenticated}
                    end;
                _ ->
                    {ok, ConnCaller}
            end;
        _ ->
            {error, unauthenticated}
    end.

resolve_wire_token_caller(ConnCaller, Transport, HeaderMap, Tok) ->
    AllowWebChannel = (Transport =:= unix) orelse is_active_gateway_machine(ConnCaller),
    Res = case {maps:get(<<"channel">>, HeaderMap, undefined), AllowWebChannel} of
        {<<"web">>, true} ->
            wot_auth:authenticate_token(Tok, web);
        {<<"web">>, false} ->
            {error, unauthenticated};
        {<<"web_bearer">>, true} ->
            wot_auth:authenticate_token(Tok, cli);
        {<<"web_bearer">>, false} ->
            {error, unauthenticated};
        _ when Transport =:= unix ->
            wot_auth:authenticate_unix_token(Tok);
        _ ->
            wot_auth:authenticate_token(Tok, cli)
    end,
    case {Res, AllowWebChannel} of
        {{ok, Ctx}, true} when is_map(Ctx) ->
            {ok, Ctx#{via_gateway => true}};
        _ ->
            Res
    end.

is_active_gateway_machine(ConnCaller) when is_map(ConnCaller) ->
    case maps:get(principal_kind, ConnCaller, undefined) of
        machine ->
            Mid = to_bin(maps:get(machine_id, ConnCaller, <<>>)),
            case Mid =/= <<>> andalso wot_auth:get_machine(Mid) of
                {ok, #{<<"revoked">> := false}} -> true;
                false -> false;
                _ -> false
            end;
        _ ->
            false
    end;
is_active_gateway_machine(_) ->
    false.

maybe_attach_wire_meta(HeaderMap, Args, CallerMap) when is_map(CallerMap) ->
    Digest = first_nonempty_bin([
        maps:get(<<"action_digest">>, HeaderMap, undefined),
        maps:get(<<"stepup_action_digest">>, HeaderMap, undefined),
        maps:get(<<"action_digest">>, Args, undefined),
        maps:get(<<"stepup_action_digest">>, Args, undefined)
    ]),
    case Digest of
        undefined -> CallerMap;
        D -> CallerMap#{action_digest => D}
    end;
maybe_attach_wire_meta(_HeaderMap, _Args, CallerOther) ->
    CallerOther.

maybe_attach_action_digest(Caller0, Args, CallerCtx) when is_map(CallerCtx) ->
    CallerDigest = case is_map(Caller0) of
        true -> maps:get(action_digest, Caller0, maps:get(<<"action_digest">>, Caller0, undefined));
        false -> undefined
    end,
    ViaGw = is_map(Caller0) andalso (maps:get(via_gateway, Caller0, false) =:= true),
    Ctx1 = case ViaGw of
        true -> CallerCtx#{via_gateway => true};
        false -> CallerCtx
    end,
    Digest = first_nonempty_bin([
        CallerDigest,
        maps:get(<<"action_digest">>, Args, undefined),
        maps:get(<<"stepup_action_digest">>, Args, undefined)
    ]),
    case Digest of
        undefined -> Ctx1;
        D -> Ctx1#{action_digest => D}
    end.

first_nonempty_bin([]) ->
    undefined;
first_nonempty_bin([B | _Rest]) when is_binary(B), B =/= <<>> ->
    B;
first_nonempty_bin([_ | Rest]) ->
    first_nonempty_bin(Rest).

maybe_enrich_thread_kind_for_grant(Method, Args)
  when (Method =:= <<"thread_get">> orelse Method =:= <<"thread_post_create">> orelse Method =:= <<"thread_edit">>),
       is_map(Args) ->
    HasKind = (maps:get(<<"kind">>, Args, undefined) =/= undefined)
        orelse (maps:get(<<"thread_kind">>, Args, undefined) =/= undefined),
    Repo = maps:get(<<"repo">>, Args, <<>>),
    Num = maps:get(<<"num">>, Args, undefined),
    case (not HasKind) andalso is_binary(Repo) andalso Repo =/= <<>>
         andalso is_integer(Num) andalso Num > 0
         andalso whereis(wot_engine_port) =/= undefined of
        false ->
            Args;
        true ->
            BrainCtx = #{
                principal_kind => user,
                user_id => <<"@brain">>,
                user_name => <<"Wot Brain">>,
                user_email => <<"brain@wot.local">>,
                via => [],
                grant => wot_grant:full_user_grant()
            },
            case call_engine_api(BrainCtx, <<"thread_get">>, #{<<"repo">> => Repo, <<"num">> => Num}, <<>>) of
                {ok, #{<<"kind">> := ActualKind}} when is_binary(ActualKind), ActualKind =/= <<>> ->
                    Args#{<<"thread_kind">> => ActualKind};
                _ ->
                    Args
            end
    end;
maybe_enrich_thread_kind_for_grant(_Method, Args) ->
    Args.

handle_attachment_purge(CallerCtx, Repo, AttId, Args) ->
    BrainCtx = #{
        principal_kind => user,
        user_id => <<"@brain">>,
        user_name => <<"Wot Brain">>,
        user_email => <<"brain@wot.local">>,
        via => [],
        grant => wot_grant:full_user_grant()
    },
    CoreCaller = (prepare_core_caller(CallerCtx))#{hw_verified => true},
    InfoRes = call_engine_api(BrainCtx, <<"attachment_info">>, #{<<"repo">> => Repo, <<"attachment_id">> => AttId}, <<>>),
    case InfoRes of
        {ok, Info} when is_map(Info) ->
            StorageKind = to_bin(maps:get(<<"storage_kind">>, Info, <<>>)),
            BlobId = to_bin(maps:get(<<"blob_id">>, Info, <<>>)),
            S3Key = to_bin(maps:get(<<"s3_key">>, Info, <<>>)),
            IsCasOnly = (StorageKind =:= <<"cas">>) orelse (BlobId =/= <<>> andalso S3Key =:= <<>> andalso StorageKind =/= <<"s3">>),
            IsHybrid = (StorageKind =:= <<"s3">>) andalso (BlobId =/= <<>>),
            case {IsCasOnly, IsHybrid} of
                {true, _} ->
                    case wot_gc:purge(Repo, BlobId, CoreCaller) of
                        {ok, GcData} ->
                            Epoch = maps:get(<<"epoch">>, GcData, current_purge_epoch_safe()),
                            PurgedNs = erlang:system_time(nanosecond),
                            OutData = GcData#{
                                <<"repo">> => Repo,
                                <<"attachment_id">> => AttId,
                                <<"blob_id">> => BlobId,
                                <<"storage_kind">> => <<"cas">>,
                                <<"purged">> => true,
                                <<"epoch">> => Epoch,
                                <<"purged_ns">> => PurgedNs
                            },
                            finalize_attachment_purge_audit_and_event(CallerCtx, Repo, AttId, BlobId, Epoch, PurgedNs, OutData);
                        {error, _} = GcErr ->
                            GcErr
                    end;
                {false, true} ->
                    case wot_gc:purge(Repo, BlobId, CoreCaller) of
                        {ok, GcData} ->
                            NewEpoch = maps:get(<<"epoch">>, GcData, current_purge_epoch_safe()),
                            case call_engine_api(CallerCtx, <<"attachment_s3_purge">>, Args#{<<"epoch">> => NewEpoch}, <<>>) of
                                {ok, S3Data} when is_map(S3Data) ->
                                    FinalEpoch = max(NewEpoch, maps:get(<<"epoch">>, S3Data, NewEpoch)),
                                    PurgedNs = maps:get(<<"purged_ns">>, S3Data, erlang:system_time(nanosecond)),
                                    OutData = S3Data#{
                                        <<"blob_id">> => BlobId,
                                        <<"epoch">> => FinalEpoch,
                                        <<"scrubbed_chunks">> => maps:get(<<"scrubbed_chunks">>, GcData, [])
                                    },
                                    finalize_attachment_purge_audit_and_event(CallerCtx, Repo, AttId, BlobId, FinalEpoch, PurgedNs, OutData);
                                Err ->
                                    Err
                            end;
                        {error, _} = GcErr ->
                            GcErr
                    end;
                {false, false} ->
                    purge_pure_s3_attachment(CallerCtx, Repo, AttId, Args)
            end;
        _ ->
            purge_pure_s3_attachment(CallerCtx, Repo, AttId, Args)
    end.

purge_pure_s3_attachment(CallerCtx, Repo, AttId, Args) ->
    BrainEpoch = case whereis(wot_gc) of
        Pid when is_pid(Pid) ->
            case wot_gc:advance_purge_epoch(Repo, AttId) of
                {ok, NextE} -> NextE;
                _ -> wot_gc:purge_epoch()
            end;
        undefined ->
            0
    end,
    Args1 = Args#{<<"epoch">> => BrainEpoch},
    case call_engine_api(CallerCtx, <<"attachment_s3_purge">>, Args1, <<>>) of
        {ok, Data} when is_map(Data) ->
            Epoch = max(BrainEpoch, maps:get(<<"epoch">>, Data, BrainEpoch)),
            PurgedNs = maps:get(<<"purged_ns">>, Data, 0),
            finalize_attachment_purge_audit_and_event(CallerCtx, Repo, AttId, <<>>, Epoch, PurgedNs, Data#{<<"epoch">> => Epoch});
        Err ->
            Err
    end.

finalize_attachment_purge_audit_and_event(CallerCtx, Repo, AttId, BlobId, Epoch, PurgedNs, OutData) ->
    Detail0 = #{<<"attachment_id">> => AttId, <<"epoch">> => Epoch},
    Detail = case BlobId of
        <<>> -> Detail0;
        _ -> Detail0#{<<"blob_id">> => BlobId}
    end,
    case wot_audit:log_event(
        <<"attachment_s3_purge">>,
        wot_auth:principal_string(CallerCtx),
        Repo,
        Detail
    ) of
        ok ->
            Ev0 = #{
                repo => Repo,
                attachment_id => AttId,
                epoch => Epoch,
                purged_ns => PurgedNs,
                affected_paths => []
            },
            Ev = case BlobId of
                <<>> -> Ev0;
                _ -> Ev0#{blob_id => BlobId}
            end,
            _ = wot_events:emit(attachment_purged, Ev),
            {ok, OutData};
        {error, _} = AuditErr ->
            AuditErr
    end.

handle_batch_read(CallerCtx, Args) ->
    Ops = to_list_safe(maps:get(<<"ops">>, Args, [])),
    case length(Ops) > 16 of
        true ->
            {error, {path_invalid, <<"batch_read exceeds max 16 ops">>}};
        false ->
            Results = [execute_one_batch_read_item(CallerCtx, Item) || Item <- Ops],
            {ok, #{<<"results">> => Results}}
    end.

execute_one_batch_read_item(CallerCtx, Item) when is_map(Item) ->
    ItemId = to_bin(maps:get(<<"id">>, Item, <<>>)),
    SubMethod = normalize_method(to_bin(maps:get(<<"method">>, Item, maps:get(<<"op">>, Item, <<>>)))),
    SubArgs = case maps:get(<<"args">>, Item, #{}) of
        M when is_map(M) -> M;
        _ -> #{}
    end,
    Forbidden = (SubMethod =:= <<>>)
        orelse wot_grant:is_mutating_method(SubMethod)
        orelse is_owner_action_op(SubMethod)
        orelse is_machine_only_op(SubMethod)
        orelse (SubMethod =:= <<"batch_read">>),
    case Forbidden of
        true ->
            {Code, Msg} = error_to_wire({path_invalid, <<"mutating or privileged operation forbidden in batch_read">>}),
            #{<<"id">> => ItemId, <<"ok">> => false, <<"err">> => #{<<"code">> => Code, <<"msg">> => Msg}};
        false ->
            case dispatch_authenticated(CallerCtx, SubMethod, SubArgs, <<>>, []) of
                {ok, Data} when is_map(Data) ->
                    Projected = maybe_project_batch_fields(Data, maps:get(<<"fields">>, Item, undefined)),
                    #{<<"id">> => ItemId, <<"ok">> => true, <<"data">> => Projected};
                {ok, Data, _Extra} when is_map(Data) ->
                    Projected = maybe_project_batch_fields(Data, maps:get(<<"fields">>, Item, undefined)),
                    #{<<"id">> => ItemId, <<"ok">> => true, <<"data">> => Projected};
                {error, Reason} ->
                    {Code, Msg} = error_to_wire(Reason),
                    #{<<"id">> => ItemId, <<"ok">> => false, <<"err">> => #{<<"code">> => Code, <<"msg">> => Msg}}
            end
    end;
execute_one_batch_read_item(_CallerCtx, _BadItem) ->
    #{<<"id">> => <<>>, <<"ok">> => false, <<"err">> => #{<<"code">> => <<"path_invalid">>, <<"msg">> => <<"invalid batch item">>}}.

maybe_project_batch_fields(Data, Fields) when is_list(Fields), Fields =/= [] ->
    Keys = [to_bin(F) || F <- Fields],
    maps:with(Keys, Data);
maybe_project_batch_fields(Data, _) ->
    Data.

enrich_engine_reply(<<"stat">>, Args, Data) when is_map(Data) ->
    Repo = to_bin(maps:get(<<"repo">>, Args, <<>>)),
    StatPath = to_bin(maps:get(<<"path">>, Args, maps:get(<<"path">>, Data, <<>>))),
    AclEpoch = wot_auth:get_acl_epoch(),
    PurgeEpoch = max(maps:get(<<"purge_epoch">>, Data, 0), current_purge_epoch_safe()),
    DomainHash = wot_ref:format_blake3(wot_auth:acl_domain_hash(Repo, StatPath)),
    ModeVal = maps:get(<<"mode">>, Data, 8#100644),
    ExecBool = case maps:get(<<"executable">>, Data, undefined) of
        B when is_boolean(B) -> B;
        _ when is_integer(ModeVal) -> (ModeVal band 8#111) =/= 0;
        _ when is_binary(ModeVal) -> (ModeVal =:= <<"100755">>) orelse (ModeVal =:= <<"0755">>);
        _ -> false
    end,
    Data#{
        <<"purged">> => maps:get(<<"purged">>, Data, false) =:= true,
        <<"executable">> => ExecBool,
        <<"mode">> => ModeVal,
        <<"acl_epoch">> => max(maps:get(<<"acl_epoch">>, Data, 0), AclEpoch),
        <<"purge_epoch">> => PurgeEpoch,
        <<"acl_domain_hash">> => DomainHash
    };
enrich_engine_reply(<<"show">>, _Args, Data) when is_map(Data) ->
    case maps:is_key(<<"changed_paths">>, Data) of
        true ->
            Data;
        false ->
            Data#{<<"changed_paths">> => extract_show_paths(Data)}
    end;
enrich_engine_reply(_Method, _Args, Data) ->
    Data.

current_purge_epoch_safe() ->
    case whereis(wot_gc) of
        Pid when is_pid(Pid) -> wot_gc:purge_epoch();
        undefined -> 0
    end.

call_repo_or_single_status(CallerCtx, Repo, ChangeId, Args) ->
    case call_engine_api(CallerCtx, <<"status">>, Args, <<>>) of
        {error, #{<<"code">> := <<"path_invalid">>}} when ChangeId =:= <<>> ->
            fallback_repo_status_list(CallerCtx, Repo, Args);
        Other ->
            Other
    end.

fallback_repo_status_list(CallerCtx, Repo, Args) ->
    case call_engine_api(CallerCtx, <<"radar">>, #{<<"repo">> => Repo}, <<>>) of
        {error, _} = Err ->
            Err;
        {ok, RadarMap} when is_map(RadarMap) ->
            Active = maps:get(<<"active">>, RadarMap, []),
            Cids = lists:usort([
                to_bin(Cid)
                || Entry <- Active,
                   is_map(Entry),
                   Cid <- [maps:get(<<"change_id">>, Entry, undefined)],
                   is_binary(Cid),
                   Cid =/= <<>>
            ]),
            Views = lists:filtermap(
                fun(Cid) ->
                    case call_engine_api(CallerCtx, <<"status">>, #{<<"repo">> => Repo, <<"change_id">> => Cid}, <<>>) of
                        {ok, V} when is_map(V) -> {true, V};
                        _ -> false
                    end
                end,
                Cids
            ),
            case parse_status_offset_cursor(maps:get(<<"cursor">>, Args, undefined), length(Views)) of
                {error, _} = CursorErr ->
                    CursorErr;
                {ok, Start} ->
                    Sliced = lists:nthtail(Start, Views),
                    Cap = case maps:get(<<"limit">>, Args, 50) of
                        L when is_integer(L), L > 0 -> min(L, 200);
                        _ -> 50
                    end,
                    {Page, NextCursor} = case length(Sliced) > Cap of
                        true ->
                            {P, _} = lists:split(Cap, Sliced),
                            {P, <<"offset:", (integer_to_binary(Start + Cap))/binary>>};
                        false ->
                            {Sliced, null}
                    end,
                    {ok, #{
                        <<"repo">> => Repo,
                        <<"main_seq">> => 0,
                        <<"changes">> => Page,
                        <<"open_changes">> => Page,
                        <<"next_cursor">> => NextCursor
                    }}
            end
    end.

parse_status_offset_cursor(undefined, _Total) ->
    {ok, 0};
parse_status_offset_cursor(null, _Total) ->
    {ok, 0};
parse_status_offset_cursor(<<>>, _Total) ->
    {ok, 0};
parse_status_offset_cursor(<<"offset:", Rest/binary>>, Total) ->
    try binary_to_integer(Rest) of
        N when N >= 0 -> {ok, min(N, Total)};
        _ -> {error, {path_invalid, <<"invalid status cursor">>}}
    catch
        _:_ -> {error, {path_invalid, <<"invalid status cursor">>}}
    end;
parse_status_offset_cursor(_, _Total) ->
    {error, {path_invalid, <<"invalid status cursor">>}}.

format_wire_reply(ReqId, {ok, Data}) ->
    [{wire_ok_header(ReqId, Data), <<>>}];
format_wire_reply(ReqId, {ok, Data, Payload}) when is_binary(Payload) ->
    [{wire_ok_header(ReqId, Data), Payload}];
format_wire_reply(ReqId, {ok, Data, ExtraFrames}) when is_list(ExtraFrames) ->
    First = {wire_ok_header(ReqId, Data), <<>>},
    FollowUps = [
        {wire_ok_header(ReqId, ChunkHdr), ChunkPayload}
        || {ChunkHdr, ChunkPayload} <- ExtraFrames
    ],
    [First | FollowUps];
format_wire_reply(ReqId, {error, Reason}) ->
    [wire_err_frame(ReqId, Reason)].

wire_ok_header(ReqId, Data) ->
    #{
        <<"v">> => ?WIRE_VERSION,
        <<"req_id">> => ReqId,
        <<"ok">> => true,
        <<"data">> => sanitize_json(Data)
    }.

wire_err_frame(ReqId, Reason) ->
    {Code, Msg} = error_to_wire(Reason),
    Header = #{
        <<"v">> => ?WIRE_VERSION,
        <<"req_id">> => ReqId,
        <<"ok">> => false,
        <<"err">> => #{
            <<"code">> => Code,
            <<"msg">> => Msg
        }
    },
    {Header, <<>>}.

%% Ensure every error code emitted on the wire is one of the 26 §21.2 `WireErrorCode` variants.
normalize_wire_code(Code0) ->
    C = to_bin(Code0),
    case is_valid_wire_code(C) of
        true -> C;
        false -> map_alias_code(C)
    end.

is_valid_wire_code(<<"not_found">>) -> true;
is_valid_wire_code(<<"cas_mismatch">>) -> true;
is_valid_wire_code(<<"missing_object">>) -> true;
is_valid_wire_code(<<"grant_denied">>) -> true;
is_valid_wire_code(<<"acl_denied">>) -> true;
is_valid_wire_code(<<"unauthenticated">>) -> true;
is_valid_wire_code(<<"purged">>) -> true;
is_valid_wire_code(<<"lease_rejected">>) -> true;
is_valid_wire_code(<<"purged_content_present">>) -> true;
is_valid_wire_code(<<"path_invalid">>) -> true;
is_valid_wire_code(<<"case_collision">>) -> true;
is_valid_wire_code(<<"size_limit_exceeded">>) -> true;
is_valid_wire_code(<<"exact_match_ambiguous">>) -> true;
is_valid_wire_code(<<"exact_match_missing">>) -> true;
is_valid_wire_code(<<"ambiguous_prefix">>) -> true;
is_valid_wire_code(<<"waiting_on_parent">>) -> true;
is_valid_wire_code(<<"check_failed">>) -> true;
is_valid_wire_code(<<"owners_approval_missing">>) -> true;
is_valid_wire_code(<<"enospc">>) -> true;
is_valid_wire_code(<<"frame_too_large">>) -> true;
is_valid_wire_code(<<"brain_unreachable">>) -> true;
is_valid_wire_code(<<"windows_unsafe_path">>) -> true;
is_valid_wire_code(<<"user_session_required">>) -> true;
is_valid_wire_code(<<"hardware_key_required">>) -> true;
is_valid_wire_code(<<"capability_missing">>) -> true;
is_valid_wire_code(<<"attribution_mismatch">>) -> true;
is_valid_wire_code(_) -> false.

map_alias_code(<<"audit_failed">>) -> <<"enospc">>;
map_alias_code(<<"invalid_grant">>) -> <<"grant_denied">>;
map_alias_code(<<"no_machine_available">>) -> <<"capability_missing">>;
map_alias_code(<<"not_implemented">>) -> <<"brain_unreachable">>;
map_alias_code(<<"timeout">>) -> <<"brain_unreachable">>;
map_alias_code(<<"port_unavailable">>) -> <<"brain_unreachable">>;
map_alias_code(<<"storage_failed">>) -> <<"brain_unreachable">>;
map_alias_code(<<"brain_spki_unavailable">>) -> <<"brain_unreachable">>;
map_alias_code(_) -> <<"path_invalid">>.

default_error_msg(<<"user_session_required">>) ->
    <<"owner action requires a user's own session; run `wot auth login` outside agent session">>;
default_error_msg(<<"hardware_key_required">>) ->
    <<"owner action requires a fresh FIDO2 hardware security key sign-in (`wot auth login`)">>;
default_error_msg(<<"grant_denied">>) ->
    <<"operation denied by session delegation grant">>;
default_error_msg(<<"acl_denied">>) ->
    <<"operation denied by repository access lists or OWNERS policy">>;
default_error_msg(<<"unauthenticated">>) ->
    <<"missing, expired, or revoked authentication credential; run `wot auth login`">>;
default_error_msg(<<"capability_missing">>) ->
    <<"caller lacks required machine capability (`host` or `sign_results`)">>;
default_error_msg(Code) ->
    <<"operation failed with `", Code/binary, "`">>.

%%--------------------------------------------------------------------
%% Generic Helpers
%%--------------------------------------------------------------------

call_optional(Mod, Fun, Args) ->
    _ = code:ensure_loaded(Mod),
    case erlang:function_exported(Mod, Fun, length(Args)) of
        true ->
            try
                apply(Mod, Fun, Args)
            catch
                _:_ -> {error, brain_unreachable}
            end;
        false ->
            {error, brain_unreachable}
    end.

normalize_method(M) when is_atom(M) ->
    string:lowercase(atom_to_binary(M, utf8));
normalize_method(M) when is_binary(M) ->
    string:lowercase(M);
normalize_method(M) when is_list(M) ->
    string:lowercase(unicode:characters_to_binary(M)).

normalize_json_keys(Map) when is_map(Map) ->
    maps:fold(
        fun(K, V, Acc) ->
            NormV = case is_map(V) of
                true -> normalize_json_keys(V);
                false when is_list(V) -> [normalize_json_item(I) || I <- V];
                false -> V
            end,
            Acc#{to_bin(K) => NormV}
        end,
        #{},
        Map
    ).

normalize_json_item(M) when is_map(M) -> normalize_json_keys(M);
normalize_json_item(L) when is_list(L) -> [normalize_json_item(I) || I <- L];
normalize_json_item(V) -> V.

sanitize_json(M) when is_map(M) ->
    maps:fold(fun(K, V, Acc) -> Acc#{to_bin(K) => sanitize_json(V)} end, #{}, M);
sanitize_json(B) when is_binary(B) -> B;
sanitize_json(true) -> true;
sanitize_json(false) -> false;
sanitize_json(null) -> null;
sanitize_json(undefined) -> null;
sanitize_json(A) when is_atom(A) -> atom_to_binary(A, utf8);
sanitize_json(I) when is_integer(I) -> I;
sanitize_json(F) when is_float(F) -> F;
sanitize_json(L) when is_list(L) ->
    [sanitize_json(X) || X <- L];
sanitize_json(Other) ->
    ?LOG_WARNING(#{event => non_json_term_redacted, term => Other}),
    <<"[redacted]">>.

ws_table_put(WsId, Rec) ->
    gen_server:call(?MODULE, {ws_put, WsId, Rec}).

ws_table_delete(WsId) ->
    gen_server:call(?MODULE, {ws_delete, WsId}).

validate_args_api_paths(<<"commit">>, Args) ->
    Edits = to_list_safe(maps:get(<<"edits">>, Args, [])),
    check_commit_edits_paths(Edits);
validate_args_api_paths(<<"resolve_conflict">>, Args) ->
    case maps:find(<<"path">>, Args) of
        error -> ok;
        {ok, P} -> validate_path_field_val(P, false)
    end;
validate_args_api_paths(<<"split_change">>, Args) ->
    Items = to_list_safe(maps:get(<<"paths_or_hunks">>, Args, maps:get(<<"paths">>, Args, []))),
    check_split_paths(Items);
validate_args_api_paths(<<"list">>, Args) ->
    R1 = case maps:find(<<"dir">>, Args) of
        error -> ok;
        {ok, D} -> validate_path_field_val(D, true)
    end,
    case R1 of
        {error, _} = Err -> Err;
        ok ->
            case maps:find(<<"path">>, Args) of
                error -> ok;
                {ok, P} -> validate_path_field_val(P, true)
            end
    end;
validate_args_api_paths(<<"radar">>, Args) ->
    case maps:get(<<"paths">>, Args, undefined) of
        Ps when is_list(Ps) -> check_paths_list(Ps, true);
        _ -> ok
    end;
validate_args_api_paths(Method, Args) ->
    AllowEmpty = lists:member(Method, [
        <<"log">>, <<"diff">>, <<"show">>, <<"search">>,
        <<"findings">>, <<"symbols">>, <<"map">>, <<"impact">>
    ]),
    AllowGlob = is_filter_glob_method_srv(Method),
    R1 = case maps:find(<<"path">>, Args) of
        error -> ok;
        {ok, P} -> validate_path_or_glob_val(P, AllowEmpty, AllowGlob)
    end,
    case R1 of
        {error, _} = Err -> Err;
        ok ->
            R2 = case maps:find(<<"path_scope">>, Args) of
                error -> ok;
                {ok, undefined} -> ok;
                {ok, null} -> ok;
                {ok, <<>>} -> ok;
                {ok, PS} -> validate_path_field_val(PS, false)
            end,
            case R2 of
                {error, _} = Err2 -> Err2;
                ok ->
                    case maps:get(<<"paths">>, Args, undefined) of
                        Ps when is_list(Ps) -> check_paths_or_globs_list(Ps, AllowEmpty, AllowGlob);
                        _ -> ok
                    end
            end
    end.

-spec is_filter_glob_method_srv(binary()) -> boolean().
is_filter_glob_method_srv(<<"search">>) -> true;
is_filter_glob_method_srv(<<"symbols">>) -> true;
is_filter_glob_method_srv(<<"map">>) -> true;
is_filter_glob_method_srv(<<"impact">>) -> true;
is_filter_glob_method_srv(_) -> false.

-spec has_glob_meta_srv(binary()) -> boolean().
has_glob_meta_srv(Bin) ->
    binary:match(Bin, [<<"*">>, <<"?">>, <<"[">>, <<"{">>]) =/= nomatch.

-spec extract_glob_dir_prefix_srv(binary()) -> binary().
extract_glob_dir_prefix_srv(GlobBin) ->
    Segs = binary:split(GlobBin, <<"/">>, [global]),
    LiteralSegs = lists:takewhile(fun(Seg) -> not has_glob_meta_srv(Seg) end, Segs),
    case LiteralSegs of
        [] -> <<>>;
        _ -> iolist_to_binary(lists:join(<<"/">>, LiteralSegs))
    end.

-spec can_caller_read_acl_glob(binary(), binary(), binary()) -> boolean().
can_caller_read_acl_glob(Repo, UserId, GlobBin) ->
    case extract_glob_dir_prefix_srv(GlobBin) of
        <<>> ->
            %% Repo-level access was already verified via `has_repo_access`;
            %% `apply_repo_acls_to_grant` narrows the effective grant per rule.
            true;
        Prefix ->
            wot_auth:check_acl_read(Repo, UserId, Prefix)
                orelse has_readable_acl_rule_below(Repo, UserId, Prefix)
    end.

-spec has_readable_acl_rule_below(binary(), binary(), binary()) -> boolean().
has_readable_acl_rule_below(Repo, UserId, DirPrefix) ->
    AclsMap = wot_auth:get_acls_map(),
    ReposMap = maps:get(<<"repos">>, AclsMap, #{}),
    case maps:find(Repo, ReposMap) of
        {ok, #{<<"rules">> := Rules}} when is_list(Rules) ->
            lists:any(
                fun(Rule) ->
                    RulePfx = trim_slashes_bin(maps:get(<<"path_prefix">>, Rule, <<>>)),
                    RulePfx =/= <<>>
                        andalso prefix_covers_one(DirPrefix, RulePfx)
                        andalso wot_auth:check_acl_read(Repo, UserId, RulePfx)
                end,
                Rules
            );
        _ ->
            false
    end.

-spec check_paths_or_globs_list([term()], boolean(), boolean()) -> ok | {error, path_invalid}.
check_paths_or_globs_list([], _AllowEmpty, _AllowGlob) ->
    ok;
check_paths_or_globs_list([P | Rest], AllowEmpty, AllowGlob) ->
    case validate_path_or_glob_val(P, AllowEmpty, AllowGlob) of
        ok -> check_paths_or_globs_list(Rest, AllowEmpty, AllowGlob);
        Err -> Err
    end.

-spec validate_path_or_glob_val(term(), boolean(), boolean()) -> ok | {error, path_invalid}.
validate_path_or_glob_val(undefined, _AllowEmpty, _AllowGlob) -> ok;
validate_path_or_glob_val(null, _AllowEmpty, _AllowGlob) -> ok;
validate_path_or_glob_val(P, AllowEmpty, false) ->
    validate_path_field_val(P, AllowEmpty);
validate_path_or_glob_val(P, AllowEmpty, true) ->
    try to_bin(P) of
        Bin ->
            case has_glob_meta_srv(Bin) of
                true -> validate_filter_glob_api_bin(Bin);
                false -> validate_strict_api_path_bin(Bin, AllowEmpty)
            end
    catch
        _:_ -> {error, path_invalid}
    end.

-spec validate_filter_glob_api_bin(binary()) -> ok | {error, path_invalid}.
validate_filter_glob_api_bin(<<>>) ->
    {error, path_invalid};
validate_filter_glob_api_bin(GlobBin) ->
    case validate_strict_api_path_bin(GlobBin, false) of
        {error, _} = Err ->
            Err;
        ok ->
            Segs = binary:split(GlobBin, <<"/">>, [global]),
            case lists:any(fun is_forbidden_glob_seg_srv/1, Segs) of
                true -> {error, path_invalid};
                false -> ok
            end
    end.

-spec is_forbidden_glob_seg_srv(binary()) -> boolean().
is_forbidden_glob_seg_srv(<<".wot-ws">>) ->
    true;
is_forbidden_glob_seg_srv(Seg) ->
    Lower = string:lowercase(string:trim(Seg, trailing, ". ")),
    IsGit = case Lower of
        <<".git">> -> true;
        <<".git~", Rest/binary>> -> is_83_digits_srv(Rest);
        <<"git~", Rest/binary>> -> is_83_digits_srv(Rest);
        _ -> false
    end,
    IsGit orelse has_dot_brace_branch_srv(Seg).

-spec is_83_digits_srv(binary()) -> boolean().
is_83_digits_srv(Rest) ->
    [Digits | _] = binary:split(Rest, <<".">>),
    byte_size(Digits) > 0 andalso
        lists:all(fun(B) -> B >= $0 andalso B =< $9 end, binary_to_list(Digits)).

-spec has_dot_brace_branch_srv(binary()) -> boolean().
has_dot_brace_branch_srv(Seg) ->
    case binary:match(Seg, <<"{">>) of
        nomatch ->
            false;
        {Start, 1} ->
            Rest = binary:part(Seg, Start + 1, byte_size(Seg) - Start - 1),
            case binary:split(Rest, <<"}">>) of
                [Inner, Tail] ->
                    Branches = binary:split(Inner, <<",">>, [global]),
                    lists:any(fun(B) -> B =:= <<".">> orelse B =:= <<"..">> end, Branches)
                        orelse has_dot_brace_branch_srv(Tail);
                _ ->
                    false
            end
    end.

check_commit_edits_paths([]) ->
    ok;
check_commit_edits_paths([E | Rest]) when is_map(E) ->
    Checks = [
        case maps:find(K, E) of
            error -> ok;
            {ok, undefined} -> ok;
            {ok, null} -> ok;
            {ok, V} -> validate_strict_api_path_bin(to_bin(V), false)
        end
        || K <- [<<"path">>, <<"old_path">>, <<"new_path">>]
    ],
    case lists:dropwhile(fun(R) -> R =:= ok end, Checks) of
        [Err | _] -> Err;
        [] -> check_commit_edits_paths(Rest)
    end;
check_commit_edits_paths([_ | Rest]) ->
    check_commit_edits_paths(Rest).

check_split_paths([]) ->
    ok;
check_split_paths([B | Rest]) when is_binary(B) ->
    case validate_strict_api_path_bin(B, false) of
        ok -> check_split_paths(Rest);
        Err -> Err
    end;
check_split_paths([M | Rest]) when is_map(M) ->
    case maps:find(<<"path">>, M) of
        error -> check_split_paths(Rest);
        {ok, P} ->
            case validate_path_field_val(P, false) of
                ok -> check_split_paths(Rest);
                Err -> Err
            end
    end;
check_split_paths([_ | Rest]) ->
    check_split_paths(Rest).

check_paths_list([], _AllowEmpty) ->
    ok;
check_paths_list([P | Rest], AllowEmpty) ->
    case validate_path_field_val(P, AllowEmpty) of
        ok -> check_paths_list(Rest, AllowEmpty);
        Err -> Err
    end.

validate_path_field_val(undefined, _AllowEmpty) -> ok;
validate_path_field_val(null, _AllowEmpty) -> ok;
validate_path_field_val(P, AllowEmpty) ->
    try to_bin(P) of
        Bin -> validate_strict_api_path_bin(Bin, AllowEmpty)
    catch
        _:_ -> {error, path_invalid}
    end.

validate_strict_api_path_bin(<<>>, true) ->
    ok;
validate_strict_api_path_bin(<<>>, false) ->
    {error, path_invalid};
validate_strict_api_path_bin(PathBin, _AllowEmpty) when is_binary(PathBin) ->
    case has_ctrl_or_backslash(PathBin) orelse has_drive_prefix(PathBin) of
        true ->
            {error, path_invalid};
        false ->
            S = byte_size(PathBin),
            case binary:at(PathBin, 0) =:= $/ orelse binary:at(PathBin, S - 1) =:= $/ of
                true ->
                    {error, path_invalid};
                false ->
                    Segs = binary:split(PathBin, <<"/">>, [global]),
                    case lists:any(fun(Seg) -> Seg =:= <<>> orelse Seg =:= <<".">> orelse Seg =:= <<"..">> end, Segs) of
                        true -> {error, path_invalid};
                        false -> ok
                    end
            end
    end.

has_ctrl_or_backslash(<<>>) -> false;
has_ctrl_or_backslash(<<C, _Rest/binary>>) when C < 32; C =:= 127; C =:= $\\ -> true;
has_ctrl_or_backslash(<<_, Rest/binary>>) -> has_ctrl_or_backslash(Rest).

has_drive_prefix(<<C, $:, _/binary>>) when (C >= $A andalso C =< $Z); (C >= $a andalso C =< $z) -> true;
has_drive_prefix(_) -> false.

validate_api_git_remote(UrlBin) ->
    Bin = to_bin(UrlBin),
    case Bin of
        <<"https://", _/binary>> ->
            validate_remote_https_url(Bin);
        _ ->
            MirrorRoots = load_git_mirror_roots(),
            case MirrorRoots of
                [] ->
                    case application:get_env(wot_api, allow_local_git_paths, false) of
                        true -> ok;
                        false -> {error, grant_denied}
                    end;
                _ ->
                    validate_local_mirror_path(Bin, MirrorRoots)
            end
    end.

load_git_mirror_roots() ->
    RawList = case application:get_env(wot_api, git_mirror_roots) of
        {ok, L} when is_list(L) -> L;
        _ ->
            case application:get_env(wot_core, git_mirror_roots) of
                {ok, L2} when is_list(L2) -> L2;
                _ -> read_git_mirror_roots_from_toml()
            end
    end,
    [to_bin(R) || R <- RawList, is_binary(R) orelse is_list(R)].

read_git_mirror_roots_from_toml() ->
    CfgPath = case application:get_env(wot_api, config_path) of
        {ok, P1} when P1 =/= undefined -> P1;
        _ -> application:get_env(wot_core, config_path, "config/wotd.toml")
    end,
    case tomerl:read_file(CfgPath) of
        {ok, #{<<"git_bridge">> := #{<<"mirror_roots">> := List}}} when is_list(List) -> List;
        _ -> []
    end.

validate_local_mirror_path(UrlBin, MirrorRoots) ->
    case strip_file_mirror_scheme(UrlBin) of
        {error, _} = Err ->
            Err;
        {ok, PathBin} ->
            case PathBin =/= <<>>
                andalso not has_ctrl_char(PathBin)
                andalso is_abs_mirror_path(PathBin)
                andalso not has_parent_dir_seg(PathBin) of
                false ->
                    {error, grant_denied};
                true ->
                    CanonRoots = canonical_mirror_roots(MirrorRoots),
                    case CanonRoots of
                        [] ->
                            {error, grant_denied};
                        _ ->
                            case resolve_realpath(PathBin) of
                                {error, _} ->
                                    {error, grant_denied};
                                {ok, TargetCanon} ->
                                    Matched = lists:any(
                                        fun({RawRoot, RootCanon}) ->
                                            is_path_prefix(RootCanon, TargetCanon)
                                                andalso no_symlinks_to_root(PathBin, RawRoot, RootCanon)
                                        end,
                                        CanonRoots
                                    ),
                                    case Matched of
                                        true -> ok;
                                        false -> {error, grant_denied}
                                    end
                            end
                    end
            end
    end.

strip_file_mirror_scheme(<<"file://", Rest/binary>>) ->
    case os:type() of
        {win32, nt} ->
            case Rest of
                <<"/", Drive, ":", Tail/binary>>
                  when (Drive >= $A andalso Drive =< $Z); (Drive >= $a andalso Drive =< $z) ->
                    {ok, <<Drive, ":", Tail/binary>>};
                <<"/", _/binary>> ->
                    {ok, Rest};
                _ ->
                    {error, grant_denied}
            end;
        _ ->
            case Rest of
                <<"/", _/binary>> -> {ok, Rest};
                _ -> {error, grant_denied}
            end
    end;
strip_file_mirror_scheme(UrlBin) ->
    case {binary:match(UrlBin, <<"://">>), binary:match(UrlBin, <<"git@">>)} of
        {nomatch, nomatch} -> {ok, UrlBin};
        {nomatch, {0, _}} -> {error, grant_denied};
        {nomatch, _} -> {ok, UrlBin};
        _ -> {error, grant_denied}
    end.

has_ctrl_char(<<>>) -> false;
has_ctrl_char(<<C, _Rest/binary>>) when C < 32; C =:= 127 -> true;
has_ctrl_char(<<_, Rest/binary>>) -> has_ctrl_char(Rest).

is_abs_mirror_path(<<>>) ->
    false;
is_abs_mirror_path(<<"/", _/binary>>) ->
    true;
is_abs_mirror_path(<<Drive, $:, Sep, _/binary>>)
  when ((Drive >= $A andalso Drive =< $Z) orelse (Drive >= $a andalso Drive =< $z)),
       (Sep =:= $/ orelse Sep =:= $\\) ->
    os:type() =:= {win32, nt};
is_abs_mirror_path(<<"\\\\", _/binary>>) ->
    os:type() =:= {win32, nt};
is_abs_mirror_path(_) ->
    false.

has_parent_dir_seg(PathBin) ->
    NormSep = case os:type() of
        {win32, nt} -> binary:replace(PathBin, <<"\\">>, <<"/">>, [global]);
        _ -> PathBin
    end,
    Segs = binary:split(NormSep, <<"/">>, [global]),
    lists:any(fun(Seg) -> Seg =:= <<"..">> end, Segs).

canonical_mirror_roots(RawRoots) ->
    lists:filtermap(
        fun(Raw0) ->
            Raw = to_bin(string:trim(Raw0)),
            case Raw =/= <<>>
                andalso not has_ctrl_char(Raw)
                andalso is_abs_mirror_path(Raw)
                andalso not has_parent_dir_seg(Raw) of
                true ->
                    case file:read_file_info(Raw) of
                        {ok, #file_info{type = directory}} ->
                            case resolve_realpath(Raw) of
                                {ok, Canon} -> {true, {normalize_lexical_bin(Raw), Canon}};
                                _ -> false
                            end;
                        _ ->
                            false
                    end;
                false ->
                    false
            end
        end,
        RawRoots
    ).

normalize_lexical_bin(PathBin) ->
    case filename:split(PathBin) of
        [] ->
            PathBin;
        [Root | Rest] ->
            Clean = [to_bin(S) || S <- Rest, to_bin(S) =/= <<".">>],
            to_bin(filename:join([to_bin(Root) | Clean]))
    end.

resolve_realpath(PathBin) ->
    resolve_realpath_parts([to_bin(S) || S <- filename:split(PathBin)], 32).

resolve_realpath_parts([], _Hops) ->
    {error, grant_denied};
resolve_realpath_parts([Root | Rest], Hops) ->
    resolve_parts([Root], Rest, Hops).

resolve_parts(Acc, [], _Hops) ->
    {ok, to_bin(filename:join(Acc))};
resolve_parts(Acc, [<<".">> | Rest], Hops) ->
    resolve_parts(Acc, Rest, Hops);
resolve_parts(Acc, [<<"..">> | Rest], Hops) ->
    NewAcc = case length(Acc) > 1 of
        true -> lists:droplast(Acc);
        false -> Acc
    end,
    resolve_parts(NewAcc, Rest, Hops);
resolve_parts(Acc, [Seg | Rest], Hops) ->
    CandParts = Acc ++ [Seg],
    CandBin = to_bin(filename:join(CandParts)),
    case file:read_link_info(CandBin) of
        {ok, #file_info{type = symlink}} when Hops > 0 ->
            case file:read_link(CandBin) of
                {ok, TargetRaw} ->
                    TargetBin = to_bin(TargetRaw),
                    TargetParts = [to_bin(S) || S <- filename:split(TargetBin)],
                    NewParts = case is_abs_mirror_path(TargetBin) of
                        true -> TargetParts ++ Rest;
                        false -> Acc ++ TargetParts ++ Rest
                    end,
                    resolve_realpath_parts(NewParts, Hops - 1);
                {error, _} ->
                    {error, grant_denied}
            end;
        {ok, #file_info{type = symlink}} ->
            {error, grant_denied};
        {ok, _Info} ->
            resolve_parts(CandParts, Rest, Hops);
        {error, enoent} ->
            append_nonexistent_tail(CandParts, Rest);
        {error, _} ->
            {error, grant_denied}
    end.

append_nonexistent_tail(Acc, []) ->
    {ok, to_bin(filename:join(Acc))};
append_nonexistent_tail(Acc, [<<".">> | Rest]) ->
    append_nonexistent_tail(Acc, Rest);
append_nonexistent_tail(_Acc, [<<"..">> | _]) ->
    {error, grant_denied};
append_nonexistent_tail(Acc, [Seg | Rest]) ->
    append_nonexistent_tail(Acc ++ [Seg], Rest).

split_for_prefix(PathBin) ->
    Parts = [to_bin(S) || S <- filename:split(PathBin)],
    case os:type() of
        {win32, nt} -> [to_bin(string:lowercase(P)) || P <- Parts];
        _ -> Parts
    end.

is_path_prefix(RootCanon, TargetCanon) ->
    lists:prefix(split_for_prefix(RootCanon), split_for_prefix(TargetCanon)).

paths_equal(A, B) ->
    split_for_prefix(A) =:= split_for_prefix(B).

no_symlinks_to_root(Cur0, RawRootNorm, RootCanon) ->
    Cur = normalize_lexical_bin(Cur0),
    case file:read_link_info(Cur) of
        {ok, #file_info{type = symlink}} ->
            paths_equal(Cur, RawRootNorm);
        {ok, _} ->
            step_up_or_match_root(Cur, RawRootNorm, RootCanon);
        {error, enoent} ->
            step_up_or_match_root(Cur, RawRootNorm, RootCanon);
        {error, _} ->
            false
    end.

step_up_or_match_root(Cur, RawRootNorm, RootCanon) ->
    ReachingRoot = case resolve_realpath(Cur) of
        {ok, CurCanon} -> paths_equal(CurCanon, RootCanon);
        _ -> false
    end,
    case ReachingRoot of
        true ->
            true;
        false ->
            Parent = to_bin(filename:dirname(Cur)),
            case Parent =:= Cur of
                true -> false;
                false -> no_symlinks_to_root(Parent, RawRootNorm, RootCanon)
            end
    end.

validate_remote_https_url(<<"https://", Rest/binary>>) when byte_size(Rest) > 0 ->
    case has_ctrl_or_backslash(Rest) of
        true ->
            {error, grant_denied};
        false ->
            Authority = case binary:split(Rest, <<"/">>) of
                [A | _] -> A;
                _ -> Rest
            end,
            case binary:match(Authority, <<"@">>) of
                nomatch ->
                    Host = strip_port_from_authority(Authority),
                    case is_disallowed_remote_host(Host) of
                        true -> {error, grant_denied};
                        false -> ok
                    end;
                _ ->
                    {error, grant_denied}
            end
    end;
validate_remote_https_url(_) ->
    {error, grant_denied}.

strip_port_from_authority(<<"[", Rest/binary>>) ->
    case binary:split(Rest, <<"]">>) of
        [Host | _] -> string:lowercase(Host);
        _ -> <<>>
    end;
strip_port_from_authority(Auth) ->
    case binary:split(Auth, <<":">>) of
        [Host | _] -> string:lowercase(Host);
        _ -> string:lowercase(Auth)
    end.

is_disallowed_remote_host(<<>>) ->
    true;
is_disallowed_remote_host(<<"localhost">>) ->
    true;
is_disallowed_remote_host(Host) ->
    case binary:match(Host, [<<".local">>, <<".internal">>, <<" ">>]) of
        nomatch ->
            case inet:parse_address(binary_to_list(Host)) of
                {ok, Ip} ->
                    is_private_or_loopback_ip(Ip);
                {error, _} ->
                    check_dns_not_private(binary_to_list(Host))
            end;
        _ ->
            true
    end.

check_dns_not_private(HostStr) ->
    Bad4 = case inet:getaddr(HostStr, inet) of
        {ok, Ip4} -> is_private_or_loopback_ip(Ip4);
        {error, _} -> false
    end,
    Bad6 = case inet:getaddr(HostStr, inet6) of
        {ok, Ip6} -> is_private_or_loopback_ip(Ip6);
        {error, _} -> false
    end,
    Bad4 orelse Bad6.

is_private_or_loopback_ip({0, _, _, _}) -> true;
is_private_or_loopback_ip({127, _, _, _}) -> true;
is_private_or_loopback_ip({10, _, _, _}) -> true;
is_private_or_loopback_ip({169, 254, _, _}) -> true;
is_private_or_loopback_ip({172, B, _, _}) when B >= 16, B =< 31 -> true;
is_private_or_loopback_ip({192, 168, _, _}) -> true;
is_private_or_loopback_ip({100, B, _, _}) when B >= 64, B =< 127 -> true;
is_private_or_loopback_ip({0, 0, 0, 0, 0, 0, 0, 0}) -> true;
is_private_or_loopback_ip({0, 0, 0, 0, 0, 0, 0, 1}) -> true;
is_private_or_loopback_ip({16#fe80, _, _, _, _, _, _, _}) -> true;
is_private_or_loopback_ip({A, _, _, _, _, _, _, _}) when (A band 16#fe00) =:= 16#fc00 -> true;
is_private_or_loopback_ip({0, 0, 0, 0, 0, 16#ffff, HI, LO}) ->
    is_private_or_loopback_ip({HI bsr 8, HI band 255, LO bsr 8, LO band 255});
is_private_or_loopback_ip(_) -> false.

filter_radar_hits(CallerCtx, Repo, Hits) ->
    Uid = maps:get(user_id, CallerCtx, undefined),
    Grant = maps:get(grant, CallerCtx, wot_grant:full_user_grant()),
    IsRestricted = wot_auth:is_repo_restricted(Repo),
    lists:filtermap(
        fun(Hit) when is_map(Hit) ->
            case maps:get(<<"paths">>, Hit, undefined) of
                Paths when is_list(Paths), Paths =/= [] ->
                    Allowed = [
                        P || P <- Paths,
                        is_binary(P),
                        can_caller_read_radar_path(Uid, Grant, Repo, P)
                    ],
                    case Allowed of
                        [] -> false;
                        _ -> {true, Hit#{<<"paths">> => Allowed}}
                    end;
                _ when IsRestricted ->
                    false;
                _ ->
                    case Uid =/= undefined andalso wot_auth:has_repo_access(Repo, Uid) of
                        true -> {true, Hit};
                        false -> false
                    end
            end;
           (_) ->
            false
        end,
        Hits
    ).

can_caller_read_radar_path(Uid, Grant, Repo, Path) ->
    AclOk = (Uid =:= <<"@brain">>) orelse (is_binary(Uid) andalso wot_auth:check_acl_read(Repo, Uid, Path)),
    AclOk andalso (wot_grant:check_call(Grant, Repo, <<"read">>, [Path]) =:= ok).

-spec fuse_impact_radar(map(), map(), map()) -> map().
fuse_impact_radar(CallerCtx, Args, Data) ->
    Repo = case maps:get(<<"repo">>, Args, undefined) of
        R when is_binary(R), R =/= <<>> -> R;
        _ -> to_bin(maps:get(<<"repo">>, Data, <<>>))
    end,
    ExistingRaw = to_list_safe(maps:get(<<"radar_warnings">>, Data, [])),
    ExistingFiltered = filter_existing_impact_warnings(CallerCtx, Repo, ExistingRaw),
    case radar_mocks_enabled() of
        false ->
            MergedWarnings = merge_radar_warnings([], ExistingFiltered),
            RadarStatus = case maps:get(<<"radar_status">>, Data, undefined) of
                S when is_binary(S), S =/= <<>> -> S;
                _ -> <<"ok">>
            end,
            Data#{
                <<"radar_warnings">> => MergedWarnings,
                <<"radar_status">> => RadarStatus
            };
        true ->
            ExpandedImpactedPaths = extract_impact_paths(Data, Args),
            {RadarQueriedOk, LocalActiveRaw} = query_live_radar_for_impact(Repo, ExpandedImpactedPaths),
            LocalActive = filter_radar_hits(CallerCtx, Repo, LocalActiveRaw),
            MergedWarnings = merge_radar_warnings(LocalActive, ExistingFiltered),
            RadarStatus = resolve_impact_radar_status(RadarQueriedOk, Data),
            Data#{
                <<"radar_warnings">> => MergedWarnings,
                <<"radar_status">> => RadarStatus
            }
    end.

-spec extract_impact_paths(map(), map()) -> [binary()].
extract_impact_paths(Data, Args) ->
    RawCandidates = case maps:get(<<"nodes">>, Data, undefined) of
        Nodes when is_list(Nodes), Nodes =/= [] ->
            NodePaths = [
                P
                || N <- Nodes,
                   is_map(N),
                   P <- [maps:get(<<"path">>, N, undefined)],
                   is_binary(P)
            ],
            case NodePaths of
                [_ | _] -> NodePaths;
                [] -> fallback_impact_arg_paths(Args)
            end;
        _ ->
            fallback_impact_arg_paths(Args)
    end,
    unique_clean_impact_paths(RawCandidates, #{}, []).

-spec fallback_impact_arg_paths(map()) -> [binary()].
fallback_impact_arg_paths(Args) ->
    case maps:get(<<"paths">>, Args, undefined) of
        Ps when is_list(Ps) ->
            [to_bin(P) || P <- Ps, is_binary(P) orelse is_list(P) orelse is_atom(P)];
        _ ->
            case maps:get(<<"path">>, Args, undefined) of
                P when is_binary(P) -> [P];
                _ -> []
            end
    end.

-spec unique_clean_impact_paths([binary()], #{binary() => true}, [binary()]) -> [binary()].
unique_clean_impact_paths([], _Seen, Acc) ->
    lists:reverse(Acc);
unique_clean_impact_paths([Raw | Rest], Seen, Acc) ->
    Norm = trim_slashes_bin(Raw),
    case Norm =/= <<>> andalso (not has_glob_meta_srv(Norm)) andalso (not maps:is_key(Norm, Seen)) of
        true ->
            unique_clean_impact_paths(Rest, Seen#{Norm => true}, [Norm | Acc]);
        false ->
            unique_clean_impact_paths(Rest, Seen, Acc)
    end.

-spec query_live_radar_for_impact(binary(), [binary()]) -> {boolean(), [map()]}.
query_live_radar_for_impact(Repo, ExpandedImpactedPaths) ->
    case whereis(wot_radar) of
        Pid when is_pid(Pid) ->
            case ExpandedImpactedPaths of
                [] ->
                    {true, []};
                _ ->
                    try wot_radar:query(Repo, ExpandedImpactedPaths) of
                        {ok, Hits} ->
                            {true, [normalize_json_keys(H) || H <- Hits]}
                    catch
                        _:_ ->
                            {false, []}
                    end
            end;
        undefined ->
            {false, []}
    end.

-spec filter_existing_impact_warnings(map(), binary(), [term()]) -> [term()].
filter_existing_impact_warnings(CallerCtx, Repo, ExistingRaw) ->
    Uid = maps:get(user_id, CallerCtx, undefined),
    Grant = maps:get(grant, CallerCtx, wot_grant:full_user_grant()),
    lists:filtermap(
        fun(Item) when is_map(Item) ->
            Norm = normalize_json_keys(Item),
            case maps:find(<<"paths">>, Norm) of
                {ok, Ps} when is_list(Ps) ->
                    case filter_radar_hits(CallerCtx, Repo, [Norm]) of
                        [AllowedHit] -> {true, AllowedHit};
                        [] -> false
                    end;
                _ ->
                    case maps:find(<<"path">>, Norm) of
                        {ok, P} when is_binary(P), P =/= <<>> ->
                            case can_caller_read_radar_path(Uid, Grant, Repo, P) of
                                true -> {true, Norm};
                                false -> false
                            end;
                        _ ->
                            {true, Norm}
                    end
            end;
           (Other) ->
            {true, Other}
        end,
        ExistingRaw
    ).

-spec merge_radar_warnings([term()], [term()]) -> [term()].
merge_radar_warnings(LocalActive, EngineWarnings) ->
    dedup_radar_warnings(LocalActive ++ EngineWarnings, #{}, []).

-spec dedup_radar_warnings([term()], #{term() => true}, [term()]) -> [term()].
dedup_radar_warnings([], _Seen, Acc) ->
    lists:reverse(Acc);
dedup_radar_warnings([Item | Rest], Seen, Acc) ->
    Key = radar_warning_dedup_key(Item),
    case maps:is_key(Key, Seen) of
        true ->
            dedup_radar_warnings(Rest, Seen, Acc);
        false ->
            dedup_radar_warnings(Rest, Seen#{Key => true}, [Item | Acc])
    end.

-spec radar_warning_dedup_key(term()) -> term().
radar_warning_dedup_key(Hit) when is_map(Hit) ->
    ChangeId = maps:get(<<"change_id">>, Hit, undefined),
    WsId = maps:get(<<"ws_id">>, Hit, undefined),
    UserId = maps:get(<<"user_id">>, Hit,
        maps:get(<<"owner">>, Hit, maps:get(<<"by">>, Hit, undefined))),
    PathsKey = case maps:get(<<"paths">>, Hit, undefined) of
        Ps when is_list(Ps), Ps =/= [] ->
            {paths, lists:usort([to_bin(P) || P <- Ps])};
        _ ->
            case maps:get(<<"path">>, Hit, undefined) of
                P when is_binary(P), P =/= <<>> ->
                    {paths, [P]};
                _ ->
                    no_paths
            end
    end,
    case {ChangeId, WsId, PathsKey} of
        {Cid, _, {paths, _} = PK} when is_binary(Cid), Cid =/= <<>> ->
            {change_paths, Cid, PK, normalize_opt_bin(UserId)};
        {undefined, Wid, {paths, _} = PK} when is_binary(Wid), Wid =/= <<>> ->
            {ws_paths, Wid, PK, normalize_opt_bin(UserId)};
        _ ->
            {exact, Hit}
    end;
radar_warning_dedup_key(Other) ->
    {exact, Other}.

-spec normalize_opt_bin(term()) -> binary() | undefined.
normalize_opt_bin(undefined) -> undefined;
normalize_opt_bin(null) -> undefined;
normalize_opt_bin(B) when is_binary(B) -> B;
normalize_opt_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
normalize_opt_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
normalize_opt_bin(I) when is_integer(I) -> integer_to_binary(I);
normalize_opt_bin(_) -> undefined.

-spec resolve_impact_radar_status(boolean(), map()) -> binary().
resolve_impact_radar_status(true, _Data) ->
    <<"ok">>;
resolve_impact_radar_status(false, Data) ->
    case maps:get(<<"radar_status">>, Data, undefined) of
        S when is_binary(S), S =/= <<>> -> S;
        _ -> <<"radar_unavailable">>
    end.

resolve_change_affected_paths(CallerCtx, Repo, RevId)
  when is_binary(RevId), RevId =/= <<>> ->
    case whereis(wot_engine_port) of
        undefined ->
            undefined;
        _Port ->
            case call_engine_api(CallerCtx, <<"show">>, #{<<"repo">> => Repo, <<"rev">> => RevId}, <<>>) of
                {ok, ShowData} when is_map(ShowData) ->
                    extract_show_paths(ShowData);
                _ ->
                    undefined
            end
    end;
resolve_change_affected_paths(_CallerCtx, _Repo, _RevId) ->
    undefined.

resolve_change_id_affected_paths(CallerCtx, Repo, ChangeId) ->
    case whereis(wot_engine_port) of
        undefined ->
            undefined;
        _Port ->
            case call_engine_api(CallerCtx, <<"status">>, #{<<"repo">> => Repo, <<"change_id">> => ChangeId}, <<>>) of
                {ok, StatusMap} when is_map(StatusMap) ->
                    case first_nonempty_bin([
                        maps:get(<<"rev_id">>, StatusMap, undefined),
                        maps:get(<<"head_rev">>, StatusMap, undefined),
                        maps:get(<<"tip_rev">>, StatusMap, undefined)
                    ]) of
                        RevId when is_binary(RevId) ->
                            resolve_change_affected_paths(CallerCtx, Repo, RevId);
                        _ ->
                            undefined
                    end;
                _ ->
                    undefined
            end
    end.

maybe_put_affected_paths(Payload, undefined) ->
    Payload;
maybe_put_affected_paths(Payload, Paths) when is_list(Paths) ->
    Payload#{affected_paths => Paths}.

to_list_safe(L) when is_list(L) -> L;
to_list_safe(undefined) -> [];
to_list_safe(Other) -> [Other].

to_bin(B) when is_binary(B) -> B;
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(I) when is_integer(I) -> integer_to_binary(I).
