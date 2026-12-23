%%%-------------------------------------------------------------------
%%% @doc Application callback, top-level supervisor, single TLS 1.3
%%% listener (`listen_tls_addr`, default `:9443`, supporting port `0`),
%%% local Unix-socket listener (`api_socket_path`), Ed25519 brain
%%% certificate / SPKI fingerprint manager, and §2.2 framed
%%% connection handler for `wot_api` (§9.1, §13, §18.1, §21.1, §22.1).
%%%
%%% Implements BOTH `application` (`start/2`, `stop/1`) and `supervisor`
%%% (`start_link/0`, `start_link/1`, `init/1`) so `wot_api` starts
%%% cleanly in the `wotd` release (`{mod, {wot_api_sup, []}}`) and in
%%% standalone Common Test suites.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_api_sup).
-behaviour(application).
-behaviour(supervisor).

-export([
    %% application callbacks
    start/2,
    stop/1,
    %% supervisor & lifecycle API
    start_link/0,
    start_link/1,
    init/1,
    %% listener & certificate introspection
    get_port/0,
    get_socket_path/0,
    brain_spki_sha256/0,
    brain_spki_sha256_raw/0,
    brain_pubkey/0,
    brain_cert_der/0,
    %% framing codec (exposed for tests and internal connection handlers)
    encode_frame/2,
    decode_frame/1,
    %% listener & connection supervisor entrypoints
    start_conn_sup/0,
    start_conn_worker/2,
    conn_entry_proc/2,
    start_tls_listener/1,
    start_unix_listener/1,
    tls_listener_init/2,
    unix_listener_init/2
]).

-define(MAX_CONTROL_FRAME, 4194304).  %% 4 MiB (§21.1)
-define(MAX_STREAM_CHUNK, 1048576).   %% 1 MiB (§21.1)
-define(MAX_FOLLOWUP_FRAMES, 256).    %% 256 chunks / <=256 MiB per streamed request
-define(ETF_VERSION, 131).            %% Erlang External Term Format magic byte
-define(PT_TLS_PORT, {wot_api_sup, tls_port}).
-define(PT_UNIX_PATH, {wot_api_sup, unix_socket_path}).
-define(PT_BRAIN_CERT, {wot_api_sup, brain_cert_info}).

%%--------------------------------------------------------------------
%% `application` Callbacks
%%--------------------------------------------------------------------

-spec start(application:start_type(), term()) -> {ok, pid()} | {error, term()}.
start(_StartType, StartArgs) ->
    Opts = case is_map(StartArgs) of
        true -> StartArgs;
        false when is_list(StartArgs) ->
            case lists:all(fun(E) -> is_tuple(E) andalso tuple_size(E) =:= 2 end, StartArgs) of
                true -> maps:from_list(StartArgs);
                false -> #{}
            end;
        false -> #{}
    end,
    start_link(Opts).

-spec stop(term()) -> ok.
stop(_State) ->
    cleanup_unix_socket(),
    ok.

%%--------------------------------------------------------------------
%% `supervisor` API & Introspection
%%--------------------------------------------------------------------

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link(#{}).

-spec start_link(map() | list()) -> {ok, pid()} | {error, term()}.
start_link(OptsList) when is_list(OptsList) ->
    start_link(maps:from_list(OptsList));
start_link(Opts) when is_map(Opts) ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, Opts).

%% @doc Return the actual bound TCP port of the TLS 1.3 listener (supports port `0` in tests).
-spec get_port() -> inet:port_number().
get_port() ->
    persistent_term:get(?PT_TLS_PORT, 0).

%% @doc Return the bound local Unix domain socket path (`api_socket_path`).
-spec get_socket_path() -> binary().
get_socket_path() ->
    persistent_term:get(?PT_UNIX_PATH, <<>>).

%% @doc Lowercase 64-char hex SHA-256 fingerprint of the brain TLS certificate's
%% X.509 `SubjectPublicKeyInfo` DER (§9.1, §21.1–21.2).
-spec brain_spki_sha256() -> binary().
brain_spki_sha256() ->
    #{spki_sha256_hex := Hex} = current_or_init_brain_cert(),
    Hex.

%% @doc Raw 32-byte SHA-256 digest of the brain TLS certificate's `SubjectPublicKeyInfo` DER.
-spec brain_spki_sha256_raw() -> binary().
brain_spki_sha256_raw() ->
    #{spki_sha256_raw := Raw} = current_or_init_brain_cert(),
    Raw.

%% @doc Raw 32-byte Ed25519 public key of the brain TLS certificate.
-spec brain_pubkey() -> binary().
brain_pubkey() ->
    #{pubkey := Pub} = current_or_init_brain_cert(),
    Pub.

%% @doc Raw DER-encoded X.509 certificate of the brain TLS listener.
-spec brain_cert_der() -> binary().
brain_cert_der() ->
    #{cert_der := CertDer} = current_or_init_brain_cert(),
    CertDer.

%%--------------------------------------------------------------------
%% `supervisor` Callback
%%--------------------------------------------------------------------

init(conn_sup) ->
    SupFlags = #{
        strategy => simple_one_for_one,
        intensity => 100,
        period => 10
    },
    ConnSpec = #{
        id => wot_api_conn,
        start => {?MODULE, start_conn_worker, []},
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [?MODULE]
    },
    {ok, {SupFlags, [ConnSpec]}};
init(Opts) ->
    _ = ensure_brain_cert(Opts),
    SupFlags = #{
        strategy => one_for_one,
        intensity => 10,
        period => 10
    },
    BaseChildren = [
        #{
            id => wot_audit,
            start => {wot_audit, start_link, [Opts]},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_audit]
        },
        #{
            id => wot_auth,
            start => {wot_auth, start_link, [Opts]},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_auth]
        },
        #{
            id => wot_api_srv,
            start => {wot_api_srv, start_link, [Opts]},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_api_srv]
        },
        #{
            id => wot_api_conn_sup,
            start => {?MODULE, start_conn_sup, []},
            restart => permanent,
            shutdown => infinity,
            type => supervisor,
            modules => [?MODULE]
        }
    ],
    TlsChildren = case maps:get(enable_tls, Opts, application:get_env(wot_api, enable_tls, true)) of
        false ->
            persistent_term:put(?PT_TLS_PORT, 0),
            [];
        true ->
            [#{
                id => wot_api_tls_listener,
                start => {?MODULE, start_tls_listener, [Opts]},
                restart => permanent,
                shutdown => 5000,
                type => worker,
                modules => [?MODULE]
            }]
    end,
    DefaultEnableUnix = os:type() =/= {win32, nt},
    UnixChildren = case maps:get(enable_unix, Opts, application:get_env(wot_api, enable_unix, DefaultEnableUnix)) of
        false ->
            persistent_term:put(?PT_UNIX_PATH, <<>>),
            [];
        true ->
            [#{
                id => wot_api_unix_listener,
                start => {?MODULE, start_unix_listener, [Opts]},
                restart => permanent,
                shutdown => 5000,
                type => worker,
                modules => [?MODULE]
            }]
    end,
    {ok, {SupFlags, BaseChildren ++ TlsChildren ++ UnixChildren}}.

%%--------------------------------------------------------------------
%% Brain Ed25519 Certificate & SPKI SHA-256 Management
%%--------------------------------------------------------------------

current_or_init_brain_cert() ->
    case persistent_term:get(?PT_BRAIN_CERT, undefined) of
        #{spki_sha256_hex := _} = Existing -> Existing;
        _ -> ensure_brain_cert(#{})
    end.

ensure_brain_cert(Opts) ->
    KeyPathOpt = resolve_brain_key_path(Opts),
    HasExplicitOpt = maps:is_key(brain_ed25519_key_path, Opts)
        orelse maps:is_key(force_new_cert, Opts),
    case persistent_term:get(?PT_BRAIN_CERT, undefined) of
        #{key_source := KeyPathOpt} = Existing when not is_map_key(force_new_cert, Opts) ->
            Existing;
        #{spki_sha256_hex := _} = Existing when not HasExplicitOpt ->
            Existing;
        _ ->
            CertInfo = build_or_load_brain_cert(KeyPathOpt),
            persistent_term:put(?PT_BRAIN_CERT, CertInfo),
            CertInfo
    end.

build_or_load_brain_cert(KeyPath) ->
    {Pub32, Priv32} = load_or_generate_ed25519_key(KeyPath),
    ECKey = {'ECPrivateKey', 1, Priv32, {namedCurve, {1, 3, 101, 112}}, Pub32, asn1_NOVALUE},
    #{cert := CertDer} = public_key:pkix_test_root_cert("wotd-brain", [{key, ECKey}]),
    PlainCert = public_key:pkix_decode_cert(CertDer, plain),
    Tbs = element(2, PlainCert),
    Spki = element(8, Tbs),
    SpkiDer = public_key:der_encode('SubjectPublicKeyInfo', Spki),
    SpkiShaRaw = crypto:hash(sha256, SpkiDer),
    SpkiShaHex = string:lowercase(binary:encode_hex(SpkiShaRaw)),
    KeyDer = {'ECPrivateKey', public_key:der_encode('ECPrivateKey', ECKey)},
    #{
        key_source => KeyPath,
        pubkey => Pub32,
        cert_der => CertDer,
        key_der => KeyDer,
        spki_der => SpkiDer,
        spki_sha256_raw => SpkiShaRaw,
        spki_sha256_hex => SpkiShaHex
    }.

load_or_generate_ed25519_key(KeyPath) when is_list(KeyPath), KeyPath =/= "" ->
    case file:read_file(KeyPath) of
        {ok, <<Seed32:32/binary>>} ->
            crypto:generate_key(eddsa, ed25519, Seed32);
        {ok, Bin} ->
            Trimmed = string:trim(Bin),
            case byte_size(Trimmed) of
                64 ->
                    try binary:decode_hex(Trimmed) of
                        Seed when byte_size(Seed) =:= 32 ->
                            crypto:generate_key(eddsa, ed25519, Seed);
                        _ ->
                            erlang:error({brain_key_corrupt, KeyPath})
                    catch
                        _:_ -> erlang:error({brain_key_corrupt, KeyPath})
                    end;
                _ ->
                    try base64:decode(Trimmed) of
                        <<Seed:32/binary>> -> crypto:generate_key(eddsa, ed25519, Seed);
                        _ -> erlang:error({brain_key_corrupt, KeyPath})
                    catch
                        _:_ -> erlang:error({brain_key_corrupt, KeyPath})
                    end
            end;
        {error, enoent} ->
            generate_and_maybe_persist_seed(KeyPath);
        {error, Reason} ->
            erlang:error({brain_key_unreadable, KeyPath, Reason})
    end;
load_or_generate_ed25519_key(_) ->
    crypto:generate_key(eddsa, ed25519).

generate_and_maybe_persist_seed(KeyPath) ->
    {Pub32, Priv32} = crypto:generate_key(eddsa, ed25519),
    case KeyPath of
        "/etc/wotd/brain.key" ->
            %% Default unconfigured FHS path: persist only if `/etc/wotd` already exists; fail closed on write error.
            case filelib:is_dir("/etc/wotd") of
                true ->
                    case write_private_seed(KeyPath, Priv32) of
                        ok -> ok;
                        {error, Reason} -> erlang:error({brain_key_unwritable, KeyPath, Reason})
                    end;
                false ->
                    ok
            end;
        _ ->
            case write_private_seed(KeyPath, Priv32) of
                ok -> ok;
                {error, Reason} -> erlang:error({brain_key_unwritable, KeyPath, Reason})
            end
    end,
    {Pub32, Priv32}.

write_private_seed(KeyPath, Priv32) ->
    case filelib:ensure_dir(KeyPath) of
        ok ->
            TmpPath = KeyPath ++ ".tmp." ++ integer_to_list(erlang:unique_integer([positive])),
            case file:open(TmpPath, [write, exclusive, raw, binary]) of
                {ok, Fd} ->
                    try
                        ok = file:change_mode(TmpPath, 8#0600),
                        ok = file:write(Fd, Priv32),
                        ok = file:sync(Fd),
                        ok = file:close(Fd),
                        case file:rename(TmpPath, KeyPath) of
                            ok ->
                                _ = file:change_mode(KeyPath, 8#0600),
                                ok;
                            RenameErr ->
                                _ = file:delete(TmpPath),
                                RenameErr
                        end
                    catch
                        _:Reason ->
                            _ = file:close(Fd),
                            _ = file:delete(TmpPath),
                            {error, Reason}
                    end;
                Err ->
                    Err
            end;
        Err ->
            Err
    end.

%%--------------------------------------------------------------------
%% Single TLS 1.3 Listener (`:9443` configurable, port `0` supported)
%%--------------------------------------------------------------------

-spec start_tls_listener(map()) -> {ok, pid()} | {error, term()}.
start_tls_listener(Opts) ->
    proc_lib:start_link(?MODULE, tls_listener_init, [self(), Opts]).

tls_listener_init(Parent, Opts) ->
    process_flag(trap_exit, true),
    _ = application:ensure_all_started(ssl),
    CertInfo = ensure_brain_cert(Opts),
    {IpTuple, Port, ExplicitPort} = resolve_tls_addr(Opts),
    SslOpts = build_tls13_options(IpTuple, CertInfo),
    ListenRes = case ssl:listen(Port, SslOpts) of
        {ok, LS} ->
            {ok, LS};
        {error, eaddrinuse} when not ExplicitPort ->
            %% Default `:9443` already bound on shared test runner: bind ephemeral port cleanly.
            ssl:listen(0, SslOpts);
        Other ->
            Other
    end,
    case ListenRes of
        {ok, ListenSock} ->
            {ok, {_ActualIp, ActualPort}} = ssl:sockname(ListenSock),
            persistent_term:put(?PT_TLS_PORT, ActualPort),
            proc_lib:init_ack(Parent, {ok, self()}),
            Acceptor = spawn_link(fun() -> tls_accept_loop(ListenSock) end),
            tls_owner_loop(Parent, ListenSock, Acceptor);
        {error, Reason} ->
            proc_lib:init_ack(Parent, {error, Reason})
    end.

build_tls13_options(IpTuple, #{cert_der := CertDer, key_der := KeyDer}) ->
    VerifyFun = {
        fun
            (_Cert, {bad_cert, selfsigned_peer}, UserState) -> {valid, UserState};
            (_Cert, {bad_cert, unknown_ca}, UserState) -> {valid, UserState};
            (_Cert, {extension, _}, UserState) -> {unknown, UserState};
            (_Cert, valid, UserState) -> {valid, UserState};
            (_Cert, valid_peer, UserState) -> {valid, UserState};
            (_Cert, Reason, _UserState) -> {fail, Reason}
        end,
        ok
    },
    [
        {versions, ['tlsv1.3']},
        binary,
        {active, false},
        {reuseaddr, true},
        {ip, IpTuple},
        {certs_keys, [#{cert => CertDer, key => KeyDer}]},
        {cacerts, [CertDer]},
        {verify, verify_peer},
        {fail_if_no_peer_cert, false},
        {verify_fun, VerifyFun}
    ].

tls_owner_loop(Parent, ListenSock, Acceptor) ->
    receive
        {'EXIT', Parent, Reason} ->
            unlink(Acceptor),
            exit(Acceptor, shutdown),
            _ = ssl:close(ListenSock),
            persistent_term:put(?PT_TLS_PORT, 0),
            exit(Reason);
        {'EXIT', Acceptor, _Reason} ->
            NewAcceptor = spawn_link(fun() -> tls_accept_loop(ListenSock) end),
            tls_owner_loop(Parent, ListenSock, NewAcceptor);
        _Other ->
            tls_owner_loop(Parent, ListenSock, Acceptor)
    end.

start_conn_sup() ->
    supervisor:start_link({local, wot_api_conn_sup}, ?MODULE, conn_sup).

start_conn_worker(Kind, Sock) ->
    {ok, proc_lib:spawn_link(?MODULE, conn_entry_proc, [Kind, Sock])}.

conn_entry_proc(tls, TransportSock) ->
    tls_conn_entry(TransportSock);
conn_entry_proc(unix, ClientSock) ->
    unix_conn_entry(ClientSock).

start_supervised_conn(Kind, Sock) ->
    case whereis(wot_api_conn_sup) of
        Sup when is_pid(Sup) ->
            case supervisor:start_child(Sup, [Kind, Sock]) of
                {ok, Pid} ->
                    handoff_conn_sock(Kind, Sock, Pid);
                {error, _} ->
                    close_raw_sock(Kind, Sock)
            end;
        undefined ->
            Pid = spawn(fun() -> conn_entry_proc(Kind, Sock) end),
            handoff_conn_sock(Kind, Sock, Pid)
    end.

handoff_conn_sock(Kind, Sock, Pid) ->
    CtrlRes = case Kind of
        tls -> ssl:controlling_process(Sock, Pid);
        unix -> gen_tcp:controlling_process(Sock, Pid)
    end,
    case CtrlRes of
        ok ->
            Pid ! go,
            ok;
        {error, _} ->
            Pid ! cancel,
            close_raw_sock(Kind, Sock)
    end.

close_raw_sock(tls, Sock) -> _ = ssl:close(Sock), ok;
close_raw_sock(unix, Sock) -> _ = gen_tcp:close(Sock), ok.

tls_accept_loop(ListenSock) ->
    case ssl:transport_accept(ListenSock, 1000) of
        {ok, TransportSock} ->
            ok = start_supervised_conn(tls, TransportSock),
            tls_accept_loop(ListenSock);
        {error, timeout} ->
            tls_accept_loop(ListenSock);
        {error, closed} ->
            ok;
        {error, _} ->
            timer:sleep(25),
            tls_accept_loop(ListenSock)
    end.

tls_conn_entry(TransportSock) ->
    receive
        go ->
            case ssl:handshake(TransportSock, 10000) of
                {ok, SslSock} ->
                    ConnCaller = inspect_tls_peer_cert(SslSock),
                    case ConnCaller of
                        {reject_peer_cert, _} ->
                            _ = ssl:close(SslSock),
                            ok;
                        _ ->
                            conn_frame_loop({ssl, SslSock}, tls, ConnCaller, <<>>)
                    end;
                {error, _} ->
                    _ = ssl:close(TransportSock),
                    ok
            end;
        cancel ->
            _ = ssl:close(TransportSock),
            ok
    after 5000 ->
        _ = ssl:close(TransportSock),
        exit(normal)
    end.

inspect_tls_peer_cert(SslSock) ->
    case ssl:peercert(SslSock) of
        {ok, PeerCertDer} ->
            case wot_auth:authenticate_machine_cert(PeerCertDer) of
                {ok, MachineCtx} -> MachineCtx;
                {error, _} -> {reject_peer_cert, unauthenticated}
            end;
        {error, no_peercert} ->
            undefined;
        {error, _} ->
            {reject_peer_cert, unauthenticated}
    end.

%%--------------------------------------------------------------------
%% Local Unix-Socket Listener (`api_socket_path`)
%%--------------------------------------------------------------------

-spec start_unix_listener(map()) -> {ok, pid()} | {error, term()}.
start_unix_listener(Opts) ->
    proc_lib:start_link(?MODULE, unix_listener_init, [self(), Opts]).

unix_listener_init(Parent, Opts) ->
    process_flag(trap_exit, true),
    {TargetPath, ExplicitPath} = resolve_unix_socket_path(Opts),
    case bind_unix_socket(TargetPath, ExplicitPath) of
        {ok, ListenSock, BoundPath} ->
            persistent_term:put(?PT_UNIX_PATH, unicode:characters_to_binary(BoundPath)),
            proc_lib:init_ack(Parent, {ok, self()}),
            Acceptor = spawn_link(fun() -> unix_accept_loop(ListenSock) end),
            unix_owner_loop(Parent, ListenSock, BoundPath, Acceptor);
        {error, Reason} ->
            proc_lib:init_ack(Parent, {error, Reason})
    end.

bind_unix_socket(Path, Explicit) ->
    case try_listen_unix(Path) of
        {ok, Sock} ->
            {ok, Sock, Path};
        {error, _} when not Explicit ->
            Fallback = fallback_unix_socket_path(),
            case try_listen_unix(Fallback) of
                {ok, Sock} -> {ok, Sock, Fallback};
                Err -> Err
            end;
        Err ->
            Err
    end.

try_listen_unix(Path) ->
    case filelib:ensure_dir(Path) of
        ok ->
            _ = file:delete(Path),
            case gen_tcp:listen(0, [{ifaddr, {local, Path}}, binary, {active, false}]) of
                {ok, Sock} ->
                    case os:type() of
                        {win32, nt} ->
                            {ok, Sock};
                        _ ->
                            case file:change_mode(Path, 8#0600) of
                                ok ->
                                    {ok, Sock};
                                {error, ModeErr} ->
                                    _ = gen_tcp:close(Sock),
                                    _ = file:delete(Path),
                                    {error, ModeErr}
                            end
                    end;
                Err ->
                    Err
            end;
        {error, Reason} ->
            {error, Reason}
    end.

fallback_unix_socket_path() ->
    TmpBase = first_nonempty_env(["TMPDIR", "TEMP", "TMP"], "/tmp"),
    %% Unix domain socket sun_path max length is 104 bytes on macOS; keep path short!
    ShortTmp = case length(TmpBase) > 48 of
        true -> "/tmp";
        false -> TmpBase
    end,
    U = integer_to_list(erlang:unique_integer([positive])),
    filename:join(ShortTmp, "wotd_" ++ os:getpid() ++ "_" ++ U ++ ".sock").

first_nonempty_env([], Default) ->
    Default;
first_nonempty_env([Var | Rest], Default) ->
    case os:getenv(Var) of
        false -> first_nonempty_env(Rest, Default);
        "" -> first_nonempty_env(Rest, Default);
        Val -> Val
    end.

unix_owner_loop(Parent, ListenSock, BoundPath, Acceptor) ->
    receive
        {'EXIT', Parent, Reason} ->
            unlink(Acceptor),
            exit(Acceptor, shutdown),
            _ = gen_tcp:close(ListenSock),
            _ = file:delete(BoundPath),
            persistent_term:put(?PT_UNIX_PATH, <<>>),
            exit(Reason);
        {'EXIT', Acceptor, _Reason} ->
            NewAcceptor = spawn_link(fun() -> unix_accept_loop(ListenSock) end),
            unix_owner_loop(Parent, ListenSock, BoundPath, NewAcceptor);
        _Other ->
            unix_owner_loop(Parent, ListenSock, BoundPath, Acceptor)
    end.

unix_accept_loop(ListenSock) ->
    case gen_tcp:accept(ListenSock, 1000) of
        {ok, ClientSock} ->
            ok = start_supervised_conn(unix, ClientSock),
            unix_accept_loop(ListenSock);
        {error, timeout} ->
            unix_accept_loop(ListenSock);
        {error, closed} ->
            ok;
        {error, _} ->
            timer:sleep(25),
            unix_accept_loop(ListenSock)
    end.

unix_conn_entry(ClientSock) ->
    receive
        go ->
            conn_frame_loop({tcp, ClientSock}, unix, undefined, <<>>);
        cancel ->
            _ = gen_tcp:close(ClientSock),
            ok
    after 5000 ->
        _ = gen_tcp:close(ClientSock),
        exit(normal)
    end.

cleanup_unix_socket() ->
    case persistent_term:get(?PT_UNIX_PATH, <<>>) of
        <<>> -> ok;
        PathBin ->
            _ = file:delete(unicode:characters_to_list(PathBin)),
            persistent_term:put(?PT_UNIX_PATH, <<>>),
            ok
    end.

%%--------------------------------------------------------------------
%% §2.2 Framed Connection Loop (TLS 1.3 & Unix Domain Socket)
%%--------------------------------------------------------------------

conn_frame_loop(Sock, Transport, ConnCaller, Buf0) ->
    try
        case read_one_frame(Sock, Buf0) of
            {ok, HeaderMap, RawPayload, RestBuf} ->
                ReqId = to_bin_safe(maps:get(<<"req_id">>, HeaderMap, <<>>)),
                FollowUpCount = wot_api_srv:expected_followup_frames(HeaderMap),
                case validate_followup_budget(ConnCaller, Transport, HeaderMap, FollowUpCount) of
                    ok ->
                        case read_n_frames(Sock, FollowUpCount, RestBuf, []) of
                            {ok, ExtraInFrames, NextBuf} ->
                                ReplyFrames = wot_api_srv:handle_wire_request(
                                    ConnCaller,
                                    Transport,
                                    HeaderMap,
                                    RawPayload,
                                    ExtraInFrames
                                ),
                                case send_frames(Sock, ReplyFrames) of
                                    ok -> conn_frame_loop(Sock, Transport, ConnCaller, NextBuf);
                                    {error, _} -> sock_close(Sock)
                                end;
                            {error, FrameErr} ->
                                maybe_send_frame_error(Sock, ReqId, FrameErr),
                                sock_close(Sock)
                        end;
                    {error, ErrCode} ->
                        maybe_send_frame_error(Sock, ReqId, ErrCode),
                        sock_close(Sock)
                end;
            eof ->
                sock_close(Sock);
            {error, FrameErr} ->
                maybe_send_frame_error(Sock, <<>>, FrameErr),
                sock_close(Sock)
        end
    catch
        Class:Reason:_Stack ->
            _ = maybe_send_frame_error(
                Sock,
                <<>>,
                {internal_error, Class, Reason}
            ),
            sock_close(Sock)
    end.

validate_followup_budget(_ConnCaller, _Transport, _HeaderMap, 0) ->
    ok;
validate_followup_budget(_ConnCaller, _Transport, _HeaderMap, FollowUpCount)
  when FollowUpCount > ?MAX_FOLLOWUP_FRAMES ->
    {error, frame_too_large};
validate_followup_budget(ConnCaller, Transport, HeaderMap, _FollowUpCount) ->
    case maps:get(<<"op">>, HeaderMap, <<>>) of
        Op when Op =:= <<"auth_challenge">>; Op =:= <<"auth_verify">> ->
            {error, frame_too_large};
        _ when is_map(ConnCaller) ->
            ok;
        _ ->
            case maps:get(<<"token">>, HeaderMap, undefined) of
                Tok when is_binary(Tok), byte_size(Tok) > 0 ->
                    AuthRes = case Transport of
                        unix -> wot_auth:authenticate_unix_token(Tok);
                        tls -> wot_auth:authenticate_token(Tok)
                    end,
                    case AuthRes of
                        {ok, _} -> ok;
                        _ -> {error, unauthenticated}
                    end;
                _ ->
                    {error, unauthenticated}
            end
    end.

to_bin_safe(B) when is_binary(B) -> B;
to_bin_safe(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin_safe(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin_safe(I) when is_integer(I) -> integer_to_binary(I);
to_bin_safe(_) -> <<>>.

read_n_frames(_Sock, 0, Buf, Acc) ->
    {ok, lists:reverse(Acc), Buf};
read_n_frames(Sock, N, Buf0, Acc) ->
    case read_one_frame(Sock, Buf0) of
        {ok, Hdr, Payload, Buf1} ->
            read_n_frames(Sock, N - 1, Buf1, [{Hdr, Payload} | Acc]);
        eof ->
            {error, invalid_frame};
        {error, Reason} ->
            {error, Reason}
    end.

read_one_frame(Sock, Buf) ->
    case decode_frame(Buf) of
        {ok, HeaderMap, RawPayload, Rest} ->
            {ok, HeaderMap, RawPayload, Rest};
        {error, Reason} ->
            {error, Reason};
        more ->
            case sock_recv(Sock, 0, 60000) of
                {ok, Chunk} ->
                    NewBuf = case Buf of
                        <<>> -> Chunk;
                        _ -> <<Buf/binary, Chunk/binary>>
                    end,
                    read_one_frame(Sock, NewBuf);
                {error, closed} when Buf =:= <<>> ->
                    eof;
                {error, closed} ->
                    {error, truncated_frame};
                {error, Reason} ->
                    {error, Reason}
            end
    end.

maybe_send_frame_error(Sock, ReqId, frame_too_large) ->
    ErrHeader = #{
        <<"v">> => 1,
        <<"req_id">> => ReqId,
        <<"ok">> => false,
        <<"err">> => #{
            <<"code">> => <<"frame_too_large">>,
            <<"msg">> => <<"wire frame exceeded MAX_CONTROL_FRAME (4 MiB), MAX_STREAM_CHUNK (1 MiB), or chunk budget">>
        }
    },
    _ = sock_send(Sock, encode_frame(ErrHeader, <<>>)),
    ok;
maybe_send_frame_error(Sock, ReqId, unauthenticated) ->
    ErrHeader = #{
        <<"v">> => 1,
        <<"req_id">> => ReqId,
        <<"ok">> => false,
        <<"err">> => #{
            <<"code">> => <<"unauthenticated">>,
            <<"msg">> => <<"streamed follow-up frames require valid authentication">>
        }
    },
    _ = sock_send(Sock, encode_frame(ErrHeader, <<>>)),
    ok;
maybe_send_frame_error(Sock, ReqId, {internal_error, _, _}) ->
    ErrHeader = #{
        <<"v">> => 1,
        <<"req_id">> => ReqId,
        <<"ok">> => false,
        <<"err">> => #{
            <<"code">> => <<"brain_unreachable">>,
            <<"msg">> => <<"internal frame handler error">>
        }
    },
    _ = sock_send(Sock, encode_frame(ErrHeader, <<>>)),
    ok;
maybe_send_frame_error(_Sock, _ReqId, _OtherErr) ->
    ok.

send_frames(_Sock, []) ->
    ok;
send_frames(Sock, [{HeaderMap, RawPayload} | Rest]) ->
    try encode_frame(HeaderMap, RawPayload) of
        Bytes ->
            case sock_send(Sock, Bytes) of
                ok -> send_frames(Sock, Rest);
                Err -> Err
            end
    catch
        error:{frame_too_large, _, _} ->
            ReqId = to_bin_safe(maps:get(<<"req_id">>, HeaderMap, <<>>)),
            maybe_send_frame_error(Sock, ReqId, frame_too_large),
            {error, frame_too_large}
    end.

sock_recv({ssl, S}, Len, Timeout) -> ssl:recv(S, Len, Timeout);
sock_recv({tcp, S}, Len, Timeout) -> gen_tcp:recv(S, Len, Timeout).

sock_send({ssl, S}, Data) -> ssl:send(S, Data);
sock_send({tcp, S}, Data) -> gen_tcp:send(S, Data).

sock_close({ssl, S}) -> _ = ssl:close(S), ok;
sock_close({tcp, S}) -> _ = gen_tcp:close(S), ok.

%%--------------------------------------------------------------------
%% §2.2 Frame Encoder & Zero-Alloc-Before-Validation Decoder
%%--------------------------------------------------------------------

%% @doc Encode `{JsonHeaderMap, RawPayload}` as:
%% `<<FrameLen:32/big, JsonLen:32/big, Json:JsonLen/binary, RawPayload/binary>>`.
-spec encode_frame(map(), binary()) -> binary().
encode_frame(HeaderMap, RawPayload) when is_map(HeaderMap), is_binary(RawPayload) ->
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
                FrameLen > ?MAX_CONTROL_FRAME ->
                    erlang:error({frame_too_large, control_frame, FrameLen});
                true ->
                    <<FrameLen:32/big, JsonLen:32/big, JsonBin/binary, RawPayload/binary>>
            end
    end.

%% @doc Incremental §2.2 frame decoder. Rejects `<<131, ...>>` Erlang External
%% Term Format and oversized `FrameLen` / `RawPayload` immediately before reading
%% or copying body bytes.
-spec decode_frame(binary()) ->
    {ok, map(), binary(), binary()} |
    more |
    {error, erlang_etf | frame_too_large | invalid_frame}.
decode_frame(<<>>) ->
    more;
decode_frame(<<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_frame(Buf) when byte_size(Buf) < 4 ->
    more;
decode_frame(<<FrameLen:32/big, Rest4/binary>>) ->
    if
        FrameLen > ?MAX_CONTROL_FRAME ->
            {error, frame_too_large};
        FrameLen < 4 ->
            {error, invalid_frame};
        true ->
            decode_after_frame_len(FrameLen, Rest4)
    end.

decode_after_frame_len(_FrameLen, <<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_after_frame_len(_FrameLen, Rest4) when byte_size(Rest4) < 4 ->
    more;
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
                    decode_frame_body(JsonLen, RawLen, FrameLen - 4, Rest8)
            end
    end.

decode_frame_body(_JsonLen, _RawLen, _BodyNeed, <<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_frame_body(_JsonLen, _RawLen, BodyNeed, Rest8) when byte_size(Rest8) < BodyNeed ->
    more;
decode_frame_body(JsonLen, RawLen, _BodyNeed, Rest8) ->
    <<JsonBin:JsonLen/binary, RawPayload:RawLen/binary, Tail/binary>> = Rest8,
    try json:decode(JsonBin) of
        Map when is_map(Map) ->
            {ok, Map, RawPayload, Tail};
        _ ->
            {error, invalid_frame}
    catch
        _:_ ->
            {error, invalid_frame}
    end.

%%--------------------------------------------------------------------
%% Configuration Resolution Helpers
%%--------------------------------------------------------------------

resolve_tls_addr(Opts) ->
    case maps:get(tls_port, Opts, application:get_env(wot_api, tls_port, undefined)) of
        PortInt when is_integer(PortInt), PortInt >= 0 ->
            {{0, 0, 0, 0}, PortInt, true};
        _ ->
            case maps:get(listen_tls_addr, Opts, application:get_env(wot_api, listen_tls_addr, undefined)) of
                Addr when Addr =/= undefined ->
                    {Ip, P} = parse_host_port(to_string(Addr)),
                    {Ip, P, true};
                undefined ->
                    {Cfg, IsExplicitCfg} = read_wotd_toml(),
                    Server = maps:get(<<"server">>, Cfg, #{}),
                    Raw = to_string(maps:get(<<"listen_tls_addr">>, Server, <<"0.0.0.0:9443">>)),
                    {Ip, P} = parse_host_port(Raw),
                    {Ip, P, IsExplicitCfg}
            end
    end.

parse_host_port(":" ++ PortStr) ->
    {{0, 0, 0, 0}, list_to_integer(PortStr)};
parse_host_port(Str) ->
    case string:split(Str, ":", trailing) of
        [HostStr, PortStr] ->
            Port = list_to_integer(string:trim(PortStr)),
            CleanHost = string:trim(HostStr, both, "[] "),
            Ip = case inet:parse_address(CleanHost) of
                {ok, Parsed} -> Parsed;
                _ -> {0, 0, 0, 0}
            end,
            {Ip, Port};
        _ ->
            {{0, 0, 0, 0}, 9443}
    end.

resolve_unix_socket_path(Opts) ->
    case maps:get(api_socket_path, Opts, application:get_env(wot_api, api_socket_path, undefined)) of
        Path when Path =/= undefined ->
            {to_string(Path), true};
        undefined ->
            {Cfg, IsExplicitCfg} = read_wotd_toml(),
            Server = maps:get(<<"server">>, Cfg, #{}),
            Path = to_string(maps:get(<<"api_socket_path">>, Server, <<"/var/run/wotd/api.sock">>)),
            {Path, IsExplicitCfg}
    end.

resolve_brain_key_path(Opts) ->
    case maps:get(brain_ed25519_key_path, Opts, application:get_env(wot_api, brain_ed25519_key_path, undefined)) of
        Path when Path =/= undefined ->
            to_string(Path);
        undefined ->
            {Cfg, _} = read_wotd_toml(),
            Server = maps:get(<<"server">>, Cfg, #{}),
            to_string(maps:get(<<"brain_ed25519_key_path">>, Server, <<"/etc/wotd/brain.key">>))
    end.

read_wotd_toml() ->
    {CfgPath, IsExplicit} = case application:get_env(wot_api, config_path) of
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
    end,
    case tomerl:read_file(CfgPath) of
        {ok, Map} when is_map(Map) -> {Map, IsExplicit};
        _ -> {#{}, IsExplicit}
    end.

to_string(S) when is_list(S) -> S;
to_string(B) when is_binary(B) -> unicode:characters_to_list(B);
to_string(A) when is_atom(A) -> atom_to_list(A).
