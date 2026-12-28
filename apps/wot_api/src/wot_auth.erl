%%%-------------------------------------------------------------------
%%% @doc User authentication, optional FIDO2 `sk-ssh-ed25519` hardware-key
%%% SSHSIG sign-in (`wot-login-v1`), revocable sessions, narrowing agent
%%% delegation (`session_delegate`), `tokens_file` agent tokens, paired
%%% machines (`host` | `sign_results`), `acls.toml` access evaluation,
%%% and owner-action enforcement (`wot_auth`, §9.1–9.2, §15, §20.1,
%%% §21.1–21.2, §22.1–22.2 item 5, §24.2).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_auth).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    ensure_started/0,
    stop/0,
    init_brain/3,
    init_brain/4,
    auth_challenge/2,
    auth_challenge/3,
    challenge_signing_bytes/1,
    build_signin_tuple_cbor/6,
    auth_verify/3,
    session_delegate/3,
    revoke_session/1,
    mint_web_login_code/1,
    redeem_web_login_code/1,
    webauthn_cred_put/2,
    webauthn_cred_get/1,
    webauthn_cred_list/1,
    webauthn_cred_revoke/2,
    webauthn_cred_revoke_gateway/2,
    webauthn_cred_update_sign_count/3,
    webauthn_cred_active/2,
    webauthn_session_mint/3,
    webauthn_stepup_record/3,
    revoke_all_user_sessions/1,
    auth_me/1,
    authenticate_token/1,
    authenticate_token/2,
    authenticate_unix_token/1,
    authenticate_machine_cert/1,
    authenticate_machine_pubkey/1,
    machine_has_capability/2,
    check_owner_action/4,
    check_owner_actions/4,
    check_hw_for_repo/2,
    user_add/4,
    user_add/5,
    user_set_login_key/3,
    user_disable/2,
    get_user/1,
    machine_pair/4,
    machine_revoke/2,
    machine_list/1,
    get_machine/1,
    reload_acls/1,
    reload_acls/2,
    reload_tokens_file/0,
    reload_tokens_file/1,
    get_acl_epoch/0,
    get_acls_map/0,
    get_acl_groups/0,
    check_acl_read/3,
    check_acl_write/3,
    has_repo_access/2,
    is_repo_restricted/1,
    acl_domain_hash/2,
    repo_protected_paths/1,
    is_root_owner/2,
    evaluate_change_owners/4,
    check_no_agent_token/1,
    set_hardware_key_policy/2,
    principal_string/1,
    caller_principal_map/1,
    caller_principal_json/1,
    caller_to_principal/1,
    is_user_own_session/1,
    caller_user_id/1
]).

-ifdef(TEST).
-export([
    reset_for_test/0,
    set_repo_policy_for_test/2,
    set_user_email_for_test/2
]).
-endif.

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(TAB_USERS, wot_auth_users).
-define(TAB_SESSIONS, wot_auth_sessions).
-define(TAB_MACHINES, wot_auth_machines).
-define(TAB_CHALLENGES, wot_auth_challenges).
-define(TAB_META, wot_auth_meta).
-define(TAB_TOKENS_FILE, wot_auth_tokens_file).
-define(TAB_WEB_CODES, wot_auth_web_codes).
-define(TAB_STEPUPS, wot_auth_stepups).

-define(AUTH_DOMAIN, <<"wot-auth-v1">>).
-define(LOGIN_NAMESPACE, <<"wot-login-v1">>).
-define(SK_FLAG_UP, 16#01).
-define(SK_FLAG_UV, 16#04).
-define(WEBAUTHN_FLAG_BE, 16#08).
-define(STEPUP_TTL_NS, 120000000000).             %% 120 seconds
-define(CHALLENGE_TTL_NS, 120000000000).          %% 120 seconds
-define(MAX_CHALLENGES, 4096).
-define(DEFAULT_SESSION_TTL_NS, 43200000000000).  %% 12 hours
-define(DEFAULT_HW_FRESH_SECS, 900).
-define(SESSION_GC_INTERVAL_MS, 60000).
-define(CHALLENGE_WINDOW_NS, 60000000000).        %% 60 seconds
-define(CHALLENGE_MAX_PER_WINDOW, 20).
-define(WEB_CODE_TTL_NS, 60000000000).            %% 60 seconds
-define(MAX_WEB_CODES, 2048).
-define(MAX_USER_WEB_SESSIONS, 16).

-record(user_rec, {
    user_id :: binary(),
    display_name :: binary(),
    email :: binary(),
    login_keys :: [binary()],
    brain_owner :: boolean(),
    disabled :: boolean()
}).

-record(session_rec, {
    token_sha256 :: binary(),
    session_id :: binary(),
    principal_kind :: user | agent_session,
    user_id :: binary(),
    via :: [{user | agent_session | machine, binary()}],
    grant :: map(),
    expires_ns :: integer(),
    revoked :: boolean(),
    login_key_fp :: binary(),
    login_ns :: integer(),
    hw_flags :: non_neg_integer(),
    parent_sha256 :: binary() | undefined,
    auth_method_u8 = 0 :: non_neg_integer(),
    channel_u8 = 0 :: non_neg_integer()
}).

-record(machine_rec, {
    machine_id :: binary(),
    device_pubkey :: binary(),
    capabilities :: [binary()],
    paired_by_user_id :: binary(),
    paired_ns :: integer(),
    revoked :: boolean()
}).

-record(challenge_rec, {
    challenge_id :: binary(),
    user_id :: binary(),
    pubkey_input :: binary(),
    matched_stored_key :: binary(),
    brain_spki_raw :: binary(),
    brain_spki_hex :: binary(),
    nonce :: binary(),
    nonce_b64 :: binary(),
    exp_ns :: integer()
}).

-record(state, {
    opts :: map(),
    challenge_buckets = #{} :: map(),
    gc_timer :: reference() | undefined
}).

-record(web_code_rec, {
    code_sha256 :: binary(),
    user_id :: binary(),
    login_key_fp :: binary(),
    hw_flags :: non_neg_integer(),
    login_ns :: integer(),
    auth_method_u8 :: non_neg_integer(),
    exp_ns :: integer()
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

-ifdef(TEST).
%% @doc Clear in-memory auth state for isolated unit test runs.
-spec reset_for_test() -> ok.
reset_for_test() ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, reset_for_test).
-endif.

%%--------------------------------------------------------------------
%% Brain Bootstrap & Login (`wotd init`, `auth_challenge`, `auth_verify`)
%%--------------------------------------------------------------------

%% @doc Initialize the first brain owner (`wotd init`, `brain_owner_bool = true`).
-spec init_brain(binary() | string(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
init_brain(UserId, Email, LoginKeyBin) ->
    init_brain(UserId, UserId, Email, LoginKeyBin).

-spec init_brain(binary() | string(), binary() | string(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
init_brain(UserId0, DisplayName0, Email0, LoginKey0) ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {init_brain, to_bin(UserId0), to_bin(DisplayName0), to_bin(Email0), to_bin_raw(LoginKey0)}).

%% @doc Issue a single-use login challenge bound to
%% `(<<"wot-auth-v1">>, BrainSpkiSha256, UserId, PubKeyBin, Nonce, ExpNs)` (§21.1).
-spec auth_challenge(binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
auth_challenge(UserId0, PubKey0) ->
    auth_challenge(UserId0, PubKey0, <<"local">>).

-spec auth_challenge(binary() | string(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
auth_challenge(UserId0, PubKey0, PeerIp0) ->
    UserId = to_bin(UserId0),
    PubKey = to_bin_raw(PubKey0),
    PeerIp = to_bin(PeerIp0),
    case is_agent_token_like(UserId) orelse is_agent_token_like(PubKey) of
        true ->
            {error, user_session_required};
        false when UserId =:= <<"@brain">>; UserId =:= <<>> ->
            {error, unauthenticated};
        false ->
            {ok, Pid} = ensure_started(),
            gen_server:call(Pid, {auth_challenge, UserId, PubKey, PeerIp})
    end.

%% @doc Return the canonical deterministic-CBOR sign-in tuple bytes for a pending `ChallengeId`.
-spec challenge_signing_bytes(binary() | string()) -> {ok, binary()} | {error, not_found}.
challenge_signing_bytes(ChallengeId0) ->
    {ok, _} = ensure_started(),
    Cid = to_bin(ChallengeId0),
    case ets:lookup(?TAB_CHALLENGES, Cid) of
        [#challenge_rec{} = C] ->
            {ok, build_signin_tuple_cbor(
                ?AUTH_DOMAIN,
                C#challenge_rec.brain_spki_raw,
                C#challenge_rec.user_id,
                C#challenge_rec.pubkey_input,
                C#challenge_rec.nonce,
                C#challenge_rec.exp_ns
            )};
        [] ->
            {error, not_found}
    end.

%% @doc Encode the canonical sign-in tuple
%% `(<<"wot-auth-v1">>, BrainSpkiSha256, UserId, PubKeyBin, Nonce, ExpNs)`
%% as RFC 8949 deterministic CBOR.
-spec build_signin_tuple_cbor(binary(), binary(), binary(), binary(), binary(), integer()) -> binary().
build_signin_tuple_cbor(Domain, BrainSpki, UserId, PubKeyBin, Nonce, ExpNs) ->
    PubItem = case unicode:characters_to_binary(PubKeyBin, utf8, utf8) of
        PubKeyBin when byte_size(PubKeyBin) =/= 32 -> PubKeyBin;
        _ -> {bytes, PubKeyBin}
    end,
    SpkiItem = case byte_size(BrainSpki) of
        32 -> {bytes, BrainSpki};
        _ -> BrainSpki
    end,
    wot_cbor:encode([
        Domain,
        SpkiItem,
        UserId,
        PubItem,
        {bytes, Nonce},
        ExpNs
    ]).

%% @doc Verify a login challenge response (`auth_verify`), supporting BOTH:
%%   1. Raw Ed25519 signature (`crypto:verify(eddsa, none, ...)` over canonical sign-in tuple)
%%   2. OpenSSH `ssh-ed25519` / `sk-ssh-ed25519@openssh.com` SSHSIG (`wot-login-v1`),
%%      delegated to `wot-engine` `sshsig_verify` when running (with pure-Erlang fallback),
%%      recording `hw_flags`, `login_key_fp`, `login_ns`, `expires_ns` in `sessions` (`token_sha256`!).
%% Refuses `WOT_AGENT_TOKEN` (`{error, user_session_required}`) and fails closed if `audit_dir` is unwritable!
-spec auth_verify(binary() | string(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
auth_verify(ChallengeId0, PubKey0, Sig0) ->
    case is_agent_token_like(ChallengeId0)
      orelse is_agent_token_like(PubKey0)
      orelse is_agent_token_like(Sig0) of
        true ->
            {error, user_session_required};
        false ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(
                        Pid,
                        {auth_verify, to_bin(ChallengeId0), to_bin_raw(PubKey0), to_bin_raw(Sig0)},
                        15000
                    )
            end
    end.

%%--------------------------------------------------------------------
%% Session Delegation, Revocation & Token Authentication
%%--------------------------------------------------------------------

%% @doc Delegate a narrowed child agent session (`session_delegate`, §21.2, §22.2 item 5).
%% Strictly checks `GrantMapOrCbor` is a subset of parent's effective rights
%% (`repos`, `ro`, `rw`, `deny`, `cli_allow`), appends `{agent_session, NewId}` to `via`,
%% strips `allow_owners_approval`, and never widens rights.
-spec session_delegate(binary() | string() | map(), binary() | map(), pos_integer()) ->
    {ok, map()} | {error, term()}.
session_delegate(ParentTokenOrCtx, GrantMapOrCbor, TtlSecs)
  when is_integer(TtlSecs), TtlSecs > 0 ->
    case resolve_parent_ctx(ParentTokenOrCtx) of
        {error, _} = Err ->
            Err;
        {ok, ParentCtx} ->
            case maps:get(principal_kind, ParentCtx, undefined) of
                machine ->
                    {error, grant_denied};
                ParentKind ->
                    case ensure_valid_parent_grant(ParentKind, ParentCtx) of
                        {error, _} = GErr ->
                            GErr;
                        {ok, ParentGrant} ->
                            ParentUid = maps:get(user_id, ParentCtx, undefined),
                            case wot_grant:split_token_grant(GrantMapOrCbor) of
                                {error, _} ->
                                    {error, grant_denied};
                                {ok, ForUser, EffectiveGrantInput}
                                  when ForUser =:= undefined; ForUser =:= ParentUid ->
                                    case wot_grant:parse(EffectiveGrantInput) of
                                        {error, _} ->
                                            {error, grant_denied};
                                        {ok, RequestedGrant} ->
                                            case wot_grant:verify_subset(ParentGrant, GrantMapOrCbor) of
                                                {error, _} = SubErr ->
                                                    SubErr;
                                                ok ->
                                                    Narrowed = wot_grant:attenuate(ParentGrant, RequestedGrant),
                                                    IsMutating = maps:get(profile, Narrowed) =/= read_only
                                                        andalso maps:get(rw, Narrowed) =/= [],
                                                    case (not IsMutating) orelse (wot_audit:check_writable() =:= ok) of
                                                        false ->
                                                            {error, audit_failed};
                                                        true ->
                                                            {ok, Pid} = ensure_started(),
                                                            gen_server:call(Pid, {mint_delegated_session, ParentCtx, Narrowed, TtlSecs})
                                                    end
                                            end
                                    end;
                                {ok, _OtherUser, _} ->
                                    {error, grant_denied}
                            end
                    end
            end
    end;
session_delegate(_Parent, _Grant, _BadTtl) ->
    {error, path_invalid}.

%% @doc Revoke a session token (transitively invalidating all child agent sessions).
-spec revoke_session(binary() | string() | map()) -> ok | {error, term()}.
revoke_session(#{token_sha256 := Sha}) when is_binary(Sha), byte_size(Sha) =:= 32 ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {revoke_session_sha, Sha});
revoke_session(Token0) ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {revoke_session_sha, crypto:hash(sha256, to_bin(Token0))}).

%% @doc Mint a single-use 60-second CLI-brokered web login code (`wot auth web`, §2.2).
%% Strictly requires a human user's own session; refuses agents and `tokens_file`.
-spec mint_web_login_code(map() | binary() | string()) -> {ok, map()} | {error, term()}.
mint_web_login_code(CallerOrTok) ->
    case resolve_parent_ctx(CallerOrTok) of
        {error, _} = Err ->
            Err;
        {ok, CallerCtx} ->
            Kind = maps:get(principal_kind, CallerCtx, undefined),
            Via = maps:get(via, CallerCtx, []),
            Source = maps:get(source, CallerCtx, session),
            case Kind =:= user andalso Via =:= [] andalso Source =/= tokens_file of
                false ->
                    {error, user_session_required};
                true ->
                    case ensure_active_user_ctx(CallerCtx) of
                        {error, _} = Err ->
                            Err;
                        {ok, _UserRec, NowNs} ->
                            {ok, Pid} = ensure_started(),
                            gen_server:call(Pid, {mint_web_login_code, CallerCtx, NowNs})
                    end
            end
    end.

%% @doc Redeem a single-use 60-second web login code into a `wot_web_*` session
%% (`channel_u8 = 1`, inheriting `hw_flags`/`login_ns`) and return CSRF token + user info.
-spec redeem_web_login_code(binary() | string()) -> {ok, map()} | {error, term()}.
redeem_web_login_code(Code0) ->
    case is_agent_token_like(Code0) of
        true ->
            {error, user_session_required};
        false ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {redeem_web_login_code, to_bin(Code0)})
            end
    end.

-spec webauthn_cred_put(map() | binary(), map()) -> {ok, map()} | {error, term()}.
webauthn_cred_put(CallerOrTok, Args) ->
    with_active_user_ctx(CallerOrTok, fun(Ctx) ->
        {ok, _} = ensure_started(),
        gen_server:call(?MODULE, {webauthn_cred_put, Ctx, Args})
    end).

-spec webauthn_cred_get(binary() | string()) -> {ok, map()} | {error, term()}.
webauthn_cred_get(CredShaHex0) ->
    {ok, _} = ensure_started(),
    gen_server:call(?MODULE, {webauthn_cred_get, to_bin(CredShaHex0)}).

-spec webauthn_cred_list(map() | binary()) -> {ok, map()} | {error, term()}.
webauthn_cred_list(CallerOrTok) ->
    with_active_user_ctx(CallerOrTok, fun(Ctx) ->
        {ok, _} = ensure_started(),
        gen_server:call(?MODULE, {webauthn_cred_list, Ctx})
    end).

-spec webauthn_cred_revoke(map() | binary(), binary() | string()) -> {ok, map()} | {error, term()}.
webauthn_cred_revoke(CallerOrTok, CredShaHex0) ->
    with_active_user_ctx(CallerOrTok, fun(Ctx) ->
        {ok, _} = ensure_started(),
        gen_server:call(?MODULE, {webauthn_cred_revoke, Ctx, to_bin(CredShaHex0)})
    end).

-spec webauthn_cred_revoke_gateway(binary() | string(), binary() | string() | undefined) ->
    {ok, map()} | {error, term()}.
webauthn_cred_revoke_gateway(CredShaHex0, ReasonOpt) ->
    {ok, _} = ensure_started(),
    ReasonBin = case maybe_bin(ReasonOpt) of
        undefined -> <<"sign_count_rollback">>;
        <<>> -> <<"sign_count_rollback">>;
        R -> R
    end,
    gen_server:call(?MODULE, {webauthn_cred_revoke_gateway, to_bin(CredShaHex0), ReasonBin}).

-spec webauthn_cred_update_sign_count(binary() | string(), non_neg_integer(), boolean()) ->
    {ok, map()} | {error, term()}.
webauthn_cred_update_sign_count(CredShaHex0, NewCount, BackupState) ->
    {ok, _} = ensure_started(),
    gen_server:call(?MODULE, {webauthn_cred_update_sign_count, to_bin(CredShaHex0), NewCount, BackupState =:= true}).

-spec webauthn_session_mint(binary() | string(), non_neg_integer(), binary() | string() | undefined) ->
    {ok, map()} | {error, term()}.
webauthn_session_mint(CredShaHex0, HwFlags, ActionNoteOpt) ->
    {ok, _} = ensure_started(),
    NoteBin = case maybe_bin(ActionNoteOpt) of
        undefined -> <<>>;
        B -> B
    end,
    gen_server:call(?MODULE, {webauthn_session_mint, to_bin(CredShaHex0), HwFlags, NoteBin}).

-spec webauthn_stepup_record(map() | binary(), non_neg_integer(), binary() | string()) ->
    {ok, map()} | {error, term()}.
webauthn_stepup_record(CallerOrTok, HwFlags, ActionDigest0) ->
    with_active_user_ctx(CallerOrTok, fun(Ctx) ->
        {ok, _} = ensure_started(),
        gen_server:call(?MODULE, {webauthn_stepup_record, Ctx, HwFlags, to_bin(ActionDigest0)})
    end).

%% @doc Revoke all sessions belonging to the authenticated user (`POST /api/v1/auth/logout_all`).
-spec revoke_all_user_sessions(map() | binary() | string()) -> ok | {error, term()}.
revoke_all_user_sessions(CallerOrTok) ->
    case resolve_parent_ctx(CallerOrTok) of
        {error, _} = Err ->
            Err;
        {ok, CallerCtx} ->
            Kind = maps:get(principal_kind, CallerCtx, undefined),
            Via = maps:get(via, CallerCtx, []),
            Source = maps:get(source, CallerCtx, session),
            case Kind =:= user andalso Via =:= [] andalso Source =/= tokens_file of
                false ->
                    {error, user_session_required};
                true ->
                    UserId = maps:get(user_id, CallerCtx),
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {revoke_all_user_sessions, UserId})
            end
    end.

%% @doc Return authenticated caller profile, live security epochs, and session-bound CSRF token.
-spec auth_me(map()) -> {ok, map()} | {error, unauthenticated}.
auth_me(CallerCtx) when is_map(CallerCtx) ->
    {ok, _} = ensure_started(),
    Uid = to_bin(maps:get(user_id, CallerCtx, <<>>)),
    case Uid of
        <<>> ->
            {error, unauthenticated};
        _ ->
            UserMap = case get_user(Uid) of
                {ok, UM} -> UM;
                {error, not_found} ->
                    #{
                        <<"user_id">> => Uid,
                        <<"display_name">> => to_bin(maps:get(user_name, CallerCtx, Uid)),
                        <<"email">> => to_bin(maps:get(user_email, CallerCtx, <<>>)),
                        <<"brain_owner">> => maps:get(brain_owner, CallerCtx, false) =:= true,
                        <<"disabled">> => false
                    }
            end,
            Csrf = case maps:get(token_sha256, CallerCtx, undefined) of
                Sha when is_binary(Sha), byte_size(Sha) =:= 32 -> compute_csrf_token(Sha);
                _ -> <<>>
            end,
            PurgeEpoch = case whereis(wot_gc) of
                P when is_pid(P) ->
                    try wot_gc:purge_epoch() catch _:_ -> 0 end;
                undefined ->
                    0
            end,
            {ok, #{
                <<"user">> => UserMap,
                <<"principal">> => principal_string(CallerCtx),
                <<"principal_kind">> => atom_to_binary(maps:get(principal_kind, CallerCtx, user), utf8),
                <<"hw_flags">> => maps:get(hw_flags, CallerCtx, 0),
                <<"login_ns">> => maps:get(login_ns, CallerCtx, 0),
                <<"expires_ns">> => maps:get(expires_ns, CallerCtx, 0),
                <<"auth_method_u8">> => maps:get(auth_method_u8, CallerCtx, 0),
                <<"channel_u8">> => maps:get(channel_u8, CallerCtx, 0),
                <<"acl_epoch">> => get_acl_epoch(),
                <<"purge_epoch">> => PurgeEpoch,
                <<"csrf_token">> => Csrf,
                <<"session_context">> => caller_principal_map(CallerCtx)
            }}
    end;
auth_me(_) ->
    {error, unauthenticated}.

%% @doc Authenticate a bearer token (walks transitive parent revocation, `expires_ns`,
%% disabled user, credential active state, and channel binding).
-spec authenticate_token(binary() | string()) -> {ok, map()} | {error, unauthenticated}.
authenticate_token(Token0) ->
    authenticate_token(Token0, cli).

-spec authenticate_token(binary() | string(), cli | web) -> {ok, map()} | {error, unauthenticated}.
authenticate_token(Token0, Channel) when Channel =:= cli; Channel =:= web ->
    {ok, _} = ensure_started(),
    Token = to_bin(Token0),
    case byte_size(Token) of
        0 ->
            {error, unauthenticated};
        _ ->
            case token_prefix_matches_channel(Token, Channel) of
                false ->
                    {error, unauthenticated};
                true ->
                    TokenSha = crypto:hash(sha256, Token),
                    NowNs = erlang:system_time(nanosecond),
                    case lookup_session_by_hash(TokenSha) of
                        {ok, #session_rec{channel_u8 = ChanU8} = SessRec} ->
                            case session_channel_matches(ChanU8, Channel) of
                                false ->
                                    {error, unauthenticated};
                                true ->
                                    validate_session_chain(SessRec, NowNs, [])
                            end;
                        not_found ->
                            %% Static `tokens_file` entries are strictly disallowed on TLS & Web bearer auth.
                            {error, unauthenticated}
                    end
            end
    end.

%% @doc Authenticate a bearer token received over the local Unix-socket listener
%% (`api_socket_path`, §9.1, §21.1). Matches `tokens_file` entries
%% (`<token_id>:<sha256_hex>:<user_id>`, ALWAYS acting as an `agent_session`!),
%% and also accepts brain-issued session tokens while forcing `tokens_file`
%% credentials to `agent_session`.
-spec authenticate_unix_token(binary() | string()) -> {ok, map()} | {error, unauthenticated}.
authenticate_unix_token(Token0) ->
    {ok, _} = ensure_started(),
    Token = to_bin(Token0),
    case byte_size(Token) of
        0 ->
            {error, unauthenticated};
        _ ->
            TokenSha = crypto:hash(sha256, Token),
            case authenticate_tokens_file_entry(TokenSha) of
                {ok, Ctx} ->
                    {ok, Ctx};
                {error, unauthenticated} ->
                    authenticate_token(Token)
            end
    end.

%% @doc Authenticate a peer TLS X.509 DER client certificate presented by a machine (§9.1, §21.1).
-spec authenticate_machine_cert(binary()) -> {ok, map()} | {error, unauthenticated}.
authenticate_machine_cert(CertDer) when is_binary(CertDer) ->
    try
        Plain = public_key:pkix_decode_cert(CertDer, plain),
        Tbs = element(2, Plain),
        Spki = element(8, Tbs),
        case extract_spki_pubkey(Spki) of
            RawPub when is_binary(RawPub), byte_size(RawPub) =:= 32 ->
                authenticate_machine_pubkey(RawPub);
            _ ->
                {error, unauthenticated}
        end
    catch
        _:_ -> {error, unauthenticated}
    end.

%% @doc Look up an active paired machine by its 32-byte Ed25519 `device_pubkey`.
-spec authenticate_machine_pubkey(binary()) -> {ok, map()} | {error, unauthenticated}.
authenticate_machine_pubkey(PubKey32) when is_binary(PubKey32), byte_size(PubKey32) =:= 32 ->
    {ok, _} = ensure_started(),
    Matches = ets:foldl(
        fun(#machine_rec{device_pubkey = PK, revoked = Revoked} = M, Acc) ->
            case (not Revoked) andalso crypto:hash_equals(PK, PubKey32) of
                true -> [M | Acc];
                false -> Acc
            end
        end,
        [],
        ?TAB_MACHINES
    ),
    case Matches of
        [#machine_rec{} = M | _] ->
            {ok, #{
                principal_kind => machine,
                machine_id => M#machine_rec.machine_id,
                capabilities => M#machine_rec.capabilities,
                device_pubkey => M#machine_rec.device_pubkey,
                paired_by_user_id => M#machine_rec.paired_by_user_id,
                via => [{machine, M#machine_rec.machine_id}]
            }};
        [] ->
            {error, unauthenticated}
    end;
authenticate_machine_pubkey(_) ->
    {error, unauthenticated}.

-spec machine_has_capability(binary() | string(), atom() | binary() | string()) -> boolean().
machine_has_capability(MachineId0, Cap0) ->
    {ok, _} = ensure_started(),
    Mid = to_bin(MachineId0),
    Cap = to_bin(Cap0),
    case lookup_machine_rec(Mid) of
        {ok, #machine_rec{revoked = false, capabilities = Caps}} ->
            lists:member(Cap, Caps);
        _ ->
            false
    end.

%%--------------------------------------------------------------------
%% Owner Action Checks (`check_owner_action`, §9.1, §22.2 item 5)
%%--------------------------------------------------------------------

%% @doc Enforce owner-action preconditions in strict §22.2 item 5 order:
%%   1. `principal_kind == user` and empty `via` (agent session or `tokens_file` -> `{error, user_session_required}`);
%%   2. User holds permission for `Scope` (`brain` -> `brain_owner_bool`;
%%      `root` -> root `OWNERS` or brain-owner fallback if no root `OWNERS`;
%%      `{dir, Path}` -> directory `OWNERS` with `inherit` or brain-owner fallback;
%%      else `{error, acl_denied}`);
%%   3. If `hardware_key_for_owner_actions` is enabled (brain-wide or per-repo),
%%      must have `(hw_flags band 1) =/= 0` (`UP`) and `Now - login_ns =< hardware_login_fresh_secs`
%%      (else `{error, hardware_key_required}`).
-spec check_owner_action(
    map() | binary(),
    binary() | string() | undefined,
    brain | root | {dir, binary() | string()},
    atom() | binary() | string()
) -> ok | {error, user_session_required | acl_denied | hardware_key_required | unauthenticated | audit_failed}.
check_owner_action(TokenBin, Repo, Scope, ActionName) when is_binary(TokenBin) ->
    case authenticate_token(TokenBin) of
        {ok, Ctx} -> check_owner_action(Ctx, Repo, Scope, ActionName);
        {error, _} = Err -> Err
    end;
check_owner_action(CallerCtx, Repo0, Scope, ActionName) when is_map(CallerCtx) ->
    check_owner_actions(CallerCtx, Repo0, [Scope], ActionName);
check_owner_action(_, _, _, _) ->
    {error, unauthenticated}.

%% @doc Atomic multi-scope owner-action check: verifies ownership of ALL `Scopes`
%% (`lists:all`) before checking/consuming HW freshness or single-use WebAuthn step-up once.
-spec check_owner_actions(
    map() | binary(),
    binary() | string() | undefined,
    [brain | root | {dir, binary() | string()}],
    atom() | binary() | string()
) -> ok | {error, user_session_required | acl_denied | hardware_key_required | unauthenticated | audit_failed}.
check_owner_actions(TokenBin, Repo, Scopes, ActionName) when is_binary(TokenBin), is_list(Scopes) ->
    case authenticate_token(TokenBin) of
        {ok, Ctx} -> check_owner_actions(Ctx, Repo, Scopes, ActionName);
        {error, _} = Err -> Err
    end;
check_owner_actions(CallerCtx, Repo0, [], ActionName) when is_map(CallerCtx) ->
    check_owner_actions(CallerCtx, Repo0, [root], ActionName);
check_owner_actions(CallerCtx, Repo0, Scopes, ActionName) when is_map(CallerCtx), is_list(Scopes) ->
    {ok, _} = ensure_started(),
    Kind = maps:get(principal_kind, CallerCtx, undefined),
    Via = maps:get(via, CallerCtx, []),
    Source = maps:get(source, CallerCtx, session),
    case Kind =:= user andalso Via =:= [] andalso Source =/= tokens_file of
        false ->
            {error, user_session_required};
        true ->
            case ensure_active_user_ctx(CallerCtx) of
                {error, _} = Err ->
                    Err;
                {ok, UserRec, NowNs} ->
                    RepoOpt = maybe_bin(Repo0),
                    AllOwned = lists:all(
                        fun(Scope) -> has_scope_permission(UserRec, RepoOpt, Scope) end,
                        Scopes
                    ),
                    case AllOwned of
                        false ->
                            {error, acl_denied};
                        true ->
                            {HwReq, FreshSecs} = hardware_policy_for(RepoOpt),
                            case check_hw_freshness(HwReq, FreshSecs, CallerCtx, NowNs) of
                                {error, _} = HwErr ->
                                    HwErr;
                                ok ->
                                    audit_owner_scopes(CallerCtx, RepoOpt, Scopes, ActionName)
                            end
                    end
            end
    end;
check_owner_actions(_, _, _, _) ->
    {error, unauthenticated}.

%% @doc Check live hardware-key / single-use WebAuthn step-up freshness for `Repo0`
%% using `wot_auth`'s authoritative ETS policy (used by `wot_gc:purge/3`).
-spec check_hw_for_repo(map(), binary() | string() | undefined) ->
    ok | {error, hardware_key_required}.
check_hw_for_repo(CallerCtx, Repo0) when is_map(CallerCtx) ->
    RepoOpt = maybe_bin(Repo0),
    {HwReq, FreshSecs} = hardware_policy_for(RepoOpt),
    check_hw_freshness(HwReq, FreshSecs, CallerCtx, erlang:system_time(nanosecond)).

audit_owner_scopes(_CallerCtx, _RepoOpt, [], _ActionName) ->
    ok;
audit_owner_scopes(CallerCtx, RepoOpt, [Scope | Rest], ActionName) ->
    case maybe_audit_owner_action(CallerCtx, RepoOpt, Scope, ActionName) of
        ok -> audit_owner_scopes(CallerCtx, RepoOpt, Rest, ActionName);
        {error, _} = Err -> Err
    end.

%%--------------------------------------------------------------------
%% Brain-Owner User, Machine & ACL Management (§9.1, §21.2)
%%--------------------------------------------------------------------

-spec user_add(map() | binary(), binary() | string(), binary() | string() | map(), binary() | string()) ->
    {ok, map()} | {error, term()}.
user_add(Caller, UserId0, MetaMap, LoginKey0) when is_map(MetaMap) ->
    DisplayName = get_opt(MetaMap, <<"display_name">>, display_name, to_bin(UserId0)),
    Email = get_opt(MetaMap, <<"email">>, email, <<>>),
    BrainOwner = get_opt(MetaMap, <<"brain_owner">>, brain_owner, false) =:= true,
    do_user_add(Caller, to_bin(UserId0), to_bin(DisplayName), to_bin(Email), to_bin_raw(LoginKey0), BrainOwner);
user_add(Caller, UserId0, Email0, LoginKey0) ->
    user_add(Caller, UserId0, UserId0, Email0, LoginKey0).

-spec user_add(map() | binary(), binary() | string(), binary() | string(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
user_add(Caller, UserId0, DisplayName0, Email0, LoginKey0) ->
    do_user_add(Caller, to_bin(UserId0), to_bin(DisplayName0), to_bin(Email0), to_bin_raw(LoginKey0), false).

do_user_add(Caller, UserId, DisplayName, Email, LoginKeyBin, BrainOwner) ->
    case check_owner_action(Caller, undefined, brain, user_add) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {user_add, caller_str(Caller), UserId, DisplayName, Email, LoginKeyBin, BrainOwner})
            end
    end.

%% @doc Replace a user's login key (`wot user set-key`). Immediately revokes all
%% existing sessions (and transitive child agent sessions) opened with the old key!
-spec user_set_login_key(map() | binary(), binary() | string(), binary() | string()) ->
    {ok, map()} | {error, term()}.
user_set_login_key(Caller, TargetUserId0, NewLoginKey0) ->
    case check_owner_action(Caller, undefined, brain, user_set_login_key) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {user_set_login_key, caller_str(Caller), to_bin(TargetUserId0), to_bin_raw(NewLoginKey0)})
            end
    end.

-spec user_disable(map() | binary(), binary() | string()) ->
    {ok, map()} | {error, term()}.
user_disable(Caller, TargetUserId0) ->
    case check_owner_action(Caller, undefined, brain, user_disable) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {user_disable, caller_str(Caller), to_bin(TargetUserId0)})
            end
    end.

-spec get_user(binary() | string()) -> {ok, map()} | {error, not_found}.
get_user(UserId0) ->
    {ok, _} = ensure_started(),
    case lookup_user_rec(to_bin(UserId0)) of
        {ok, U} -> {ok, user_to_map(U)};
        not_found -> {error, not_found}
    end.

-spec machine_pair(
    map() | binary(),
    binary() | string(),
    binary() | string(),
    [atom() | binary() | string()]
) -> {ok, map()} | {error, term()}.
machine_pair(Caller, MachineId0, DevicePubKey0, Capabilities0) ->
    case check_owner_action(Caller, undefined, brain, machine_pair) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, CallerCtx} = resolve_parent_ctx(Caller),
                    PairedBy = maps:get(user_id, CallerCtx),
                    {ok, Pid} = ensure_started(),
                    gen_server:call(
                        Pid,
                        {machine_pair, caller_str(CallerCtx), PairedBy, to_bin(MachineId0), to_bin_raw(DevicePubKey0), Capabilities0}
                    )
            end
    end.

-spec machine_revoke(map() | binary(), binary() | string()) ->
    {ok, map()} | {error, term()}.
machine_revoke(Caller, MachineId0) ->
    case check_owner_action(Caller, undefined, brain, machine_revoke) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {machine_revoke, caller_str(Caller), to_bin(MachineId0)})
            end
    end.

-spec machine_list(map() | binary()) -> {ok, [map()]} | {error, term()}.
machine_list(Caller) ->
    case check_owner_action(Caller, undefined, brain, machine_list) of
        {error, _} = Err ->
            Err;
        ok ->
            Machines = ets:foldl(
                fun(#machine_rec{} = M, Acc) -> [machine_to_map(M) | Acc] end,
                [],
                ?TAB_MACHINES
            ),
            Sorted = lists:sort(
                fun(A, B) -> maps:get(<<"machine_id">>, A) =< maps:get(<<"machine_id">>, B) end,
                Machines
            ),
            {ok, Sorted}
    end.

-spec get_machine(binary() | string()) -> {ok, map()} | {error, not_found}.
get_machine(MachineId0) ->
    {ok, _} = ensure_started(),
    case lookup_machine_rec(to_bin(MachineId0)) of
        {ok, M} -> {ok, machine_to_map(M)};
        not_found -> {error, not_found}
    end.

%% @doc Reload `config/acls.toml`, bump monotonic `acl_epoch`, and write an audit entry (§22.1).
-spec reload_acls(map() | binary()) -> {ok, map()} | {error, term()}.
reload_acls(Caller) ->
    reload_acls(Caller, resolve_acls_path()).

-spec reload_acls(map() | binary(), binary() | string()) -> {ok, map()} | {error, term()}.
reload_acls(Caller, AclsPath0) ->
    case check_owner_action(Caller, undefined, brain, reload_acls) of
        {error, _} = Err ->
            Err;
        ok ->
            case wot_audit:check_writable() of
                {error, audit_failed} = AuditErr ->
                    AuditErr;
                ok ->
                    {ok, Pid} = ensure_started(),
                    gen_server:call(Pid, {reload_acls, caller_str(Caller), to_string(AclsPath0)})
            end
    end.

%% @doc Reload `tokens_file` (`<token_id>:<sha256_hex>:<user_id>` per line, §22.1).
-spec reload_tokens_file() -> ok.
reload_tokens_file() ->
    reload_tokens_file(resolve_tokens_file_path()).

-spec reload_tokens_file(binary() | string()) -> ok.
reload_tokens_file(Path0) ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {reload_tokens_file, to_string(Path0)}).

-spec get_acl_epoch() -> non_neg_integer().
get_acl_epoch() ->
    {ok, _} = ensure_started(),
    case ets:lookup(?TAB_META, acl_epoch) of
        [{acl_epoch, E}] -> E;
        [] -> 0
    end.

%% @doc Evaluate `config/acls.toml` longest-prefix read rule for `(Repo, UserId, Path)`.
-spec check_acl_read(binary() | string(), binary() | string(), binary() | string()) -> boolean().
check_acl_read(Repo0, UserId0, Path0) ->
    check_acl_access(read, to_bin(Repo0), to_bin(UserId0), to_bin(Path0)).

%% @doc Evaluate `config/acls.toml` longest-prefix write rule for `(Repo, UserId, Path)`.
-spec check_acl_write(binary() | string(), binary() | string(), binary() | string()) -> boolean().
check_acl_write(Repo0, UserId0, Path0) ->
    check_acl_access(write, to_bin(Repo0), to_bin(UserId0), to_bin(Path0)).

%% @doc Return `true` when `Repo` has explicit ACL rules in `config/acls.toml`.
-spec is_repo_restricted(binary() | string()) -> boolean().
is_repo_restricted(Repo0) ->
    Repo = to_bin(Repo0),
    Acls = get_acls_map(),
    ReposMap = maps:get(<<"repos">>, Acls, #{}),
    case maps:find(Repo, ReposMap) of
        {ok, RepoEntry} ->
            maps:get(<<"rules">>, RepoEntry, []) =/= [];
        error ->
            false
    end.

%% @doc Repo-level ACL check: exempts internal `<<"@brain">>` reader; on restricted repos requires
%% at least one ACL rule mentioning `UserId` (or a group containing `UserId`, or `*`) on `read` or `write`.
-spec has_repo_access(binary() | string(), binary() | string()) -> boolean().
has_repo_access(_Repo0, <<"@brain">>) ->
    true;
has_repo_access(Repo0, UserId0) ->
    Repo = to_bin(Repo0),
    UserId = to_bin(UserId0),
    Acls = get_acls_map(),
    ReposMap = maps:get(<<"repos">>, Acls, #{}),
    case maps:find(Repo, ReposMap) of
        error ->
            true;
        {ok, RepoEntry} ->
            case maps:get(<<"rules">>, RepoEntry, []) of
                [] ->
                    true;
                Rules ->
                    lists:any(
                        fun(Rule) ->
                            ReadP = maps:get(<<"read">>, Rule, []),
                            WriteP = maps:get(<<"write">>, Rule, []),
                            user_matches_owners(UserId, ReadP ++ WriteP)
                        end,
                        Rules
                    )
            end
    end.

%% @doc Compute deterministic 32-byte `acl_domain_hash` for `(Repo, PathPrefixOrRoot)` (§22.1).
-spec acl_domain_hash(binary() | string(), binary() | string()) -> binary().
acl_domain_hash(Repo0, Path0) ->
    {ok, _} = ensure_started(),
    Repo = to_bin(Repo0),
    Scope = trim_slashes(to_bin(Path0)),
    Epoch = get_acl_epoch(),
    Acls = get_acls_map(),
    Groups = maps:get(<<"groups">>, Acls, #{}),
    ReposMap = maps:get(<<"repos">>, Acls, #{}),
    RepoEntry = maps:get(Repo, ReposMap, #{}),
    Rules = maps:get(<<"rules">>, RepoEntry, []),
    Matching0 = case Scope of
        <<>> ->
            Rules;
        _ ->
            BaseList = case longest_matching_rule(Rules, Scope) of
                {ok, Base} -> [Base];
                none -> []
            end,
            BasePfx = case BaseList of
                [B] -> trim_slashes(maps:get(<<"path_prefix">>, B, <<>>));
                [] -> undefined
            end,
            ChildRules = [
                R || R <- Rules,
                P <- [trim_slashes(maps:get(<<"path_prefix">>, R, <<>>))],
                P =/= BasePfx,
                acl_prefix_matches(Scope, P)
            ],
            BaseList ++ ChildRules
    end,
    WithNormPfx = lists:sort(
        fun({PA, _}, {PB, _}) -> PA =< PB end,
        [{trim_slashes(maps:get(<<"path_prefix">>, R, <<>>)), R} || R <- Matching0]
    ),
    RulesCbor = [
        #{
            0 => Pfx,
            1 => expand_acl_principals(maps:get(<<"read">>, R, []), Groups),
            2 => expand_acl_principals(maps:get(<<"write">>, R, []), Groups)
        }
        || {Pfx, R} <- WithNormPfx
    ],
    Encoded = wot_cbor:encode([Repo, Epoch, RulesCbor]),
    wot_ref:blake3_hash(Encoded).

expand_acl_principals(Items, Groups) ->
    Expanded = lists:flatmap(
        fun(Item0) ->
            Item = to_bin(Item0),
            case Item of
                <<"group:", GroupName/binary>> ->
                    [to_bin(M) || M <- maps:get(GroupName, Groups, [])];
                _ ->
                    [Item]
            end
        end,
        Items
    ),
    lists:usort(Expanded).

%% @doc Set brain-wide `hardware_key_for_owner_actions` and `hardware_login_fresh_secs` at runtime.
-spec set_hardware_key_policy(boolean(), pos_integer()) -> ok.
set_hardware_key_policy(Required, FreshSecs) when is_boolean(Required), is_integer(FreshSecs), FreshSecs > 0 ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {set_hardware_key_policy, Required, FreshSecs}).

-ifdef(TEST).
%% @doc Seed per-repository `OWNERS` / `hardware_key_for_owner_actions` policy for standalone tests.
%% `PolicyMap` supports `#{root_owners => [<<"alice">>], dir_owners => #{<<"sub">> => #{owners => [...], inherit => true}}, hardware_key_for_owner_actions => Bool, protected_paths => [...]}`.
-spec set_repo_policy_for_test(binary() | string(), map()) -> ok.
set_repo_policy_for_test(Repo0, PolicyMap) when is_map(PolicyMap) ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {set_repo_policy_for_test, to_bin(Repo0), PolicyMap}).

%% @doc Update user email in protected ETS and engine during tests.
-spec set_user_email_for_test(binary() | string(), binary() | string()) -> ok | {error, not_found}.
set_user_email_for_test(UserId0, Email0) ->
    {ok, Pid} = ensure_started(),
    gen_server:call(Pid, {set_user_email_for_test, to_bin(UserId0), to_bin(Email0)}).
-endif.

%% @doc Format a caller context as canonical §19.1 principal string (`user:alice`, `session:s1<user:alice`, `machine:m1`).
-spec principal_string(term()) -> binary().
principal_string(#{principal_kind := machine, machine_id := Mid}) ->
    <<"machine:", (to_bin(Mid))/binary>>;
principal_string(#{<<"principal_kind">> := Kind, <<"machine_id">> := Mid})
  when Kind =:= machine; Kind =:= <<"machine">>; Kind =:= <<"Machine">>; Kind =:= 2 ->
    <<"machine:", (to_bin(Mid))/binary>>;
principal_string(Ctx) when is_map(Ctx) ->
    UserId = case caller_user_id(Ctx) of
        undefined -> <<"unknown">>;
        <<>> -> <<"unknown">>;
        U -> U
    end,
    Root = case UserId of
        <<"@brain">> -> <<"@brain">>;
        _ -> <<"user:", UserId/binary>>
    end,
    Via = get_opt(Ctx, <<"via">>, via, []),
    case Via of
        [] ->
            Root;
        _ when is_list(Via) ->
            Hops = [format_via_hop(H) || H <- lists:reverse(Via)],
            iolist_to_binary(lists:join(<<"<">>, Hops ++ [Root]));
        _ ->
            Root
    end;
principal_string(Bin) when is_binary(Bin) ->
    Bin;
principal_string(Other) ->
    to_bin(Other).

format_via_hop({user, Id}) -> <<"user:", (to_bin(Id))/binary>>;
format_via_hop({agent_session, Id}) -> <<"session:", (to_bin(Id))/binary>>;
format_via_hop({machine, Id}) -> <<"machine:", (to_bin(Id))/binary>>;
format_via_hop(#{<<"kind">> := K, <<"id">> := Id}) -> format_via_hop_kind(K, Id);
format_via_hop(#{kind := K, id := Id}) -> format_via_hop_kind(K, Id).

format_via_hop_kind(K, Id) ->
    case normalize_principal_kind_wire(K) of
        <<"AgentSession">> -> <<"session:", (to_bin(Id))/binary>>;
        <<"Machine">> -> <<"machine:", (to_bin(Id))/binary>>;
        _ -> <<"user:", (to_bin(Id))/binary>>
    end.

-spec is_user_own_session(term()) -> boolean().
is_user_own_session(Caller) when is_map(Caller) ->
    Kind = get_opt(Caller, <<"principal_kind">>, principal_kind, undefined),
    Via = get_opt(Caller, <<"via">>, via, []),
    Source = get_opt(Caller, <<"source">>, source, session),
    IsUserKind = (Kind =:= user) orelse (Kind =:= <<"user">>) orelse (Kind =:= <<"User">>) orelse (Kind =:= 0),
    IsTokensFile = (Source =:= tokens_file) orelse (Source =:= <<"tokens_file">>),
    IsUserKind andalso (Via =:= []) andalso (not IsTokensFile);
is_user_own_session(<<"user:", Rest/binary>>) ->
    binary:match(Rest, <<"<">>) =:= nomatch;
is_user_own_session(Caller) when is_binary(Caller) ->
    try json:decode(Caller) of
        Map when is_map(Map) -> is_user_own_session(Map);
        _ -> false
    catch
        _:_ -> false
    end;
is_user_own_session(_) ->
    false.

-spec caller_user_id(term()) -> binary() | undefined.
caller_user_id(Caller) when is_map(Caller) ->
    case get_opt(Caller, <<"user_id">>, user_id, undefined) of
        undefined -> undefined;
        null -> undefined;
        V -> to_bin(V)
    end;
caller_user_id(<<"user:", Uid/binary>>) ->
    case binary:split(Uid, <<"<">>) of
        [First] -> First;
        Parts -> lists:last(Parts)
    end;
caller_user_id(Caller) when is_binary(Caller) ->
    try json:decode(Caller) of
        Map when is_map(Map) -> caller_user_id(Map);
        _ -> undefined
    catch
        _:_ -> undefined
    end;
caller_user_id(_) ->
    undefined.

%% @doc Serialize an authenticated `CallerCtx` into the exact JSON map shape
%% accepted by `wot_model::SessionContext`.
-spec caller_principal_map(map()) -> map().
caller_principal_map(Ctx) when is_map(Ctx) ->
    KindStr = normalize_principal_kind_wire(get_opt(Ctx, <<"principal_kind">>, principal_kind, user)),
    UserId = to_bin(get_opt(Ctx, <<"user_id">>, user_id, <<>>)),
    {UserName, UserEmail} = case lookup_user_rec(UserId) of
        {ok, U} ->
            {U#user_rec.display_name, U#user_rec.email};
        not_found ->
            DefEmail = case UserId of
                <<>> -> <<>>;
                _ -> <<UserId/binary, "@wot.local">>
            end,
            {to_bin(get_opt(Ctx, <<"user_name">>, user_name, UserId)),
             to_bin(get_opt(Ctx, <<"user_email">>, user_email, DefEmail))}
    end,
    ViaRaw = get_opt(Ctx, <<"via">>, via, []),
    ViaJson = normalize_via_wire(ViaRaw),
    AllowOwnDefault = (KindStr =:= <<"User">>) andalso (ViaJson =:= []),
    GrantJson = normalize_grant_wire(get_opt(Ctx, <<"grant">>, grant, undefined), AllowOwnDefault),
    FpList = normalize_fp32_wire(get_opt(Ctx, <<"login_key_fp">>, login_key_fp, <<0:256>>)),
    NowNs = erlang:system_time(nanosecond),
    ExpNs = get_opt(Ctx, <<"expires_ns">>, expires_ns, NowNs + ?DEFAULT_SESSION_TTL_NS),
    Revoked = get_opt(Ctx, <<"revoked">>, revoked, false) =:= true,
    LoginNs = get_opt(Ctx, <<"login_ns">>, login_ns, NowNs),
    HwFlags = get_opt(Ctx, <<"hw_flags">>, hw_flags, 0),
    #{
        <<"principal_kind">> => KindStr,
        <<"user_id">> => UserId,
        <<"user_name">> => UserName,
        <<"user_email">> => UserEmail,
        <<"via">> => ViaJson,
        <<"grant">> => GrantJson,
        <<"expires_ns">> => ExpNs,
        <<"revoked">> => Revoked,
        <<"login_key_fp">> => FpList,
        <<"login_ns">> => LoginNs,
        <<"hw_flags">> => HwFlags
    }.

%% @doc Serialize an authenticated `CallerCtx` into the exact JSON `SessionContext`
%% string accepted by `WotVcsEngine::resolve_caller` on the `wot-engine` port.
-spec caller_principal_json(map()) -> binary().
caller_principal_json(Ctx) when is_map(Ctx) ->
    iolist_to_binary(json:encode(caller_principal_map(Ctx))).

%% @doc Coerce any caller representation (`CallerCtx` map, `"token:..."`,
%% `"token_sha256:..."`, `"user:..."`, raw JSON, string, or proplist) into
%% the `caller_principal` binary expected by `wot-engine`.
-spec caller_to_principal(term()) -> binary().
caller_to_principal(<<"token:", _/binary>> = Bin) ->
    Bin;
caller_to_principal(<<"token_sha256:", _/binary>> = Bin) ->
    Bin;
caller_to_principal(<<"{", _/binary>> = JsonBin) ->
    JsonBin;
caller_to_principal(Caller) when is_list(Caller) ->
    case io_lib:printable_unicode_list(Caller) of
        true -> caller_to_principal(unicode:characters_to_binary(Caller));
        false -> caller_to_principal(maps:from_list(Caller))
    end;
caller_to_principal(Caller) when is_map(Caller) ->
    case get_opt(Caller, <<"token">>, token, undefined) of
        Tok when is_binary(Tok), Tok =/= <<>> ->
            <<"token:", Tok/binary>>;
        _ ->
            Uid = get_opt(Caller, <<"user_id">>, user_id, <<"anonymous">>),
            caller_principal_json(Caller#{user_id => to_bin(Uid)})
    end;
caller_to_principal(<<"user:", Uid/binary>>) ->
    caller_principal_json(#{principal_kind => user, user_id => Uid});
caller_to_principal(Bin) when is_binary(Bin) ->
    Bin.

normalize_principal_kind_wire(0) -> <<"User">>;
normalize_principal_kind_wire(user) -> <<"User">>;
normalize_principal_kind_wire(<<"user">>) -> <<"User">>;
normalize_principal_kind_wire(<<"User">>) -> <<"User">>;
normalize_principal_kind_wire(1) -> <<"AgentSession">>;
normalize_principal_kind_wire(agent_session) -> <<"AgentSession">>;
normalize_principal_kind_wire(<<"agent_session">>) -> <<"AgentSession">>;
normalize_principal_kind_wire(<<"AgentSession">>) -> <<"AgentSession">>;
normalize_principal_kind_wire(2) -> <<"Machine">>;
normalize_principal_kind_wire(machine) -> <<"Machine">>;
normalize_principal_kind_wire(<<"machine">>) -> <<"Machine">>;
normalize_principal_kind_wire(<<"Machine">>) -> <<"Machine">>;
normalize_principal_kind_wire(_) -> <<"User">>.

normalize_via_wire(List) when is_list(List) ->
    lists:map(
        fun
            (V) when is_map(V) ->
                #{
                    <<"kind">> => normalize_principal_kind_wire(get_opt(V, <<"kind">>, kind, agent_session)),
                    <<"id">> => to_bin(get_opt(V, <<"id">>, id, <<>>))
                };
            ({K, Id}) ->
                #{
                    <<"kind">> => normalize_principal_kind_wire(K),
                    <<"id">> => to_bin(Id)
                }
        end,
        List
    );
normalize_via_wire(_) ->
    [].

normalize_grant_wire(undefined, AllowOwnCap) ->
    G0 = wot_grant:full_user_grant(),
    G1 = case AllowOwnCap of
        true -> G0;
        false -> G0#{allow_owners_approval => false}
    end,
    wot_grant:to_json_map(G1);
normalize_grant_wire(G, AllowOwnCap) when is_map(G) ->
    case maps:is_key(<<"ro_prefixes">>, G) orelse maps:is_key(ro_prefixes, G) of
        true ->
            Repos = case get_opt(G, <<"repos">>, repos, all) of
                all -> <<"All">>;
                <<"all">> -> <<"All">>;
                <<"All">> -> <<"All">>;
                {allow, RList} when is_list(RList) -> #{<<"Allow">> => [to_bin(R) || R <- RList]};
                RList when is_list(RList) -> #{<<"Allow">> => [to_bin(R) || R <- RList]};
                #{<<"Allow">> := _} = M -> M
            end,
            Ro = [to_bin(P) || P <- get_opt(G, <<"ro_prefixes">>, ro_prefixes, [<<>>])],
            Rw = [to_bin(P) || P <- get_opt(G, <<"rw_prefixes">>, rw_prefixes, [<<>>])],
            Deny = [to_bin(P) || P <- get_opt(G, <<"deny_prefixes">>, deny_prefixes, [])],
            RawAllowOwn = get_opt(G, <<"allow_owners_approval">>, allow_owners_approval, AllowOwnCap) =:= true,
            Base = #{
                <<"repos">> => Repos,
                <<"ro_prefixes">> => Ro,
                <<"rw_prefixes">> => Rw,
                <<"deny_prefixes">> => Deny,
                <<"allow_owners_approval">> => (AllowOwnCap andalso RawAllowOwn)
            },
            case get_opt(G, <<"cli_allow">>, cli_allow, undefined) of
                undefined -> Base;
                null -> Base;
                all -> Base;
                CliList when is_list(CliList) -> Base#{<<"cli_allow">> => [to_bin(C) || C <- CliList]}
            end;
        false ->
            GNorm = wot_grant:normalize(G),
            GClamped = case AllowOwnCap of
                true -> GNorm;
                false -> GNorm#{allow_owners_approval => false}
            end,
            wot_grant:to_json_map(GClamped)
    end.

normalize_fp32_wire(Bin) when is_binary(Bin), byte_size(Bin) =:= 32 ->
    binary_to_list(Bin);
normalize_fp32_wire(List) when is_list(List), length(List) =:= 32 ->
    List;
normalize_fp32_wire(_) ->
    lists:duplicate(32, 0).

%%--------------------------------------------------------------------
%% gen_server Callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    ok = ensure_pg_started(),
    _ = try pg:join(wot_auth_events, self()) catch _:_ -> ok end,
    init_ets_tables(),
    InitialOwners = load_initial_config(Opts),
    hydrate_from_engine(),
    seed_initial_owners(InitialOwners),
    GcTimer = erlang:send_after(?SESSION_GC_INTERVAL_MS, self(), gc_expired_sessions),
    {ok, #state{opts = Opts, gc_timer = GcTimer}}.

handle_call({set_hardware_key_policy, Required, FreshSecs}, _From, State) ->
    ets:insert(?TAB_META, {hw_policy, Required, FreshSecs}),
    application:set_env(wot_core, hardware_key_for_owner_actions, Required),
    application:set_env(wot_core, hardware_login_fresh_secs, FreshSecs),
    {reply, ok, State};

handle_call({load_and_cache_user, UserId}, _From, State) ->
    {reply, load_and_cache_user(UserId), State};

handle_call({load_and_cache_session, TokenSha}, _From, State) ->
    {reply, load_and_cache_session(TokenSha), State};

handle_call({load_and_cache_machine, MachineId}, _From, State) ->
    {reply, load_and_cache_machine(MachineId), State};

handle_call({init_brain, UserId, DisplayName, Email, LoginKeyBin}, _From, State) ->
    Res = do_init_brain(UserId, DisplayName, Email, LoginKeyBin),
    {reply, Res, State};

handle_call({auth_challenge, UserId, PubKeyBin, PeerIp}, _From, State) ->
    {Res, State1} = do_auth_challenge(UserId, PubKeyBin, PeerIp, State),
    {reply, Res, State1};

handle_call({auth_verify, ChallengeId, PubKeyBin, SigBin}, _From, State) ->
    Res = do_auth_verify(ChallengeId, PubKeyBin, SigBin),
    {reply, Res, State};

handle_call({mint_delegated_session, ParentCtx, NarrowedGrant, TtlSecs}, _From, State) ->
    Res = do_mint_delegated(ParentCtx, NarrowedGrant, TtlSecs),
    {reply, Res, State};

handle_call({revoke_session_sha, TokenSha}, _From, State) ->
    Reply = revoke_session_by_sha(TokenSha),
    {reply, Reply, State};

handle_call({mint_web_login_code, CallerCtx, NowNs}, _From, State) ->
    Res = do_mint_web_login_code(CallerCtx, NowNs),
    {reply, Res, State};

handle_call({redeem_web_login_code, CodeBin}, _From, State) ->
    Res = do_redeem_web_login_code(CodeBin),
    {reply, Res, State};

handle_call({webauthn_cred_put, CallerCtx, Args}, _From, State) ->
    Res = do_webauthn_cred_put(CallerCtx, Args),
    {reply, Res, State};

handle_call({webauthn_cred_get, CredShaHex}, _From, State) ->
    Res = do_webauthn_cred_get(CredShaHex),
    {reply, Res, State};

handle_call({webauthn_cred_list, CallerCtx}, _From, State) ->
    Res = do_webauthn_cred_list(CallerCtx),
    {reply, Res, State};

handle_call({webauthn_cred_revoke, CallerCtx, CredShaHex}, _From, State) ->
    Res = do_webauthn_cred_revoke(CallerCtx, CredShaHex),
    {reply, Res, State};

handle_call({webauthn_cred_revoke_gateway, CredShaHex, ReasonBin}, _From, State) ->
    Res = do_webauthn_cred_revoke_gateway(CredShaHex, ReasonBin),
    {reply, Res, State};

handle_call({webauthn_cred_update_sign_count, CredShaHex, NewCount, BackupState}, _From, State) ->
    Res = do_webauthn_cred_update_sign_count(CredShaHex, NewCount, BackupState),
    {reply, Res, State};

handle_call({webauthn_session_mint, CredShaHex, HwFlags, NoteBin}, _From, State) ->
    Res = do_webauthn_session_mint(CredShaHex, HwFlags, NoteBin),
    {reply, Res, State};

handle_call({webauthn_stepup_record, CallerCtx, HwFlags, ActionDigest}, _From, State) ->
    Res = do_webauthn_stepup_record(CallerCtx, HwFlags, ActionDigest),
    {reply, Res, State};

handle_call({revoke_all_user_sessions, UserId}, _From, State) ->
    Res = do_revoke_all_user_sessions(UserId),
    {reply, Res, State};

handle_call({user_add, CallerStr, UserId, DisplayName, Email, LoginKeyBin, BrainOwner}, _From, State) ->
    Res = handle_user_add(CallerStr, UserId, DisplayName, Email, LoginKeyBin, BrainOwner),
    {reply, Res, State};

handle_call({user_set_login_key, CallerStr, TargetUserId, NewLoginKeyBin}, _From, State) ->
    Res = handle_user_set_login_key(CallerStr, TargetUserId, NewLoginKeyBin),
    {reply, Res, State};

handle_call({user_disable, CallerStr, TargetUserId}, _From, State) ->
    Res = handle_user_disable(CallerStr, TargetUserId),
    {reply, Res, State};

handle_call({machine_pair, CallerStr, PairedBy, MachineId, DevicePubKeyBin, Capabilities}, _From, State) ->
    Res = handle_machine_pair(CallerStr, PairedBy, MachineId, DevicePubKeyBin, Capabilities),
    {reply, Res, State};

handle_call({machine_revoke, CallerStr, MachineId}, _From, State) ->
    Res = handle_machine_revoke(CallerStr, MachineId),
    {reply, Res, State};

handle_call({reload_acls, CallerStr, AclsPath}, _From, State) ->
    Res = handle_reload_acls(CallerStr, AclsPath),
    {reply, Res, State};

handle_call({reload_tokens_file, Path}, _From, State) ->
    load_tokens_file(Path),
    {reply, ok, State};

handle_call(Req, _From, State) ->
    handle_maybe_test_call(Req, State).

-ifdef(TEST).
handle_maybe_test_call(reset_for_test, State) ->
    ets:delete_all_objects(?TAB_USERS),
    ets:delete_all_objects(?TAB_SESSIONS),
    ets:delete_all_objects(?TAB_MACHINES),
    ets:delete_all_objects(?TAB_CHALLENGES),
    ets:delete_all_objects(?TAB_META),
    ets:delete_all_objects(?TAB_TOKENS_FILE),
    ets:delete_all_objects(?TAB_WEB_CODES),
    ets:delete_all_objects(?TAB_STEPUPS),
    InitialOwners = load_initial_config(State#state.opts),
    seed_initial_owners(InitialOwners),
    {reply, ok, State#state{challenge_buckets = #{}}};
handle_maybe_test_call({set_repo_policy_for_test, Repo, PolicyMap}, State) ->
    ets:insert(?TAB_META, {{repo_policy, Repo}, PolicyMap}),
    {reply, ok, State};
handle_maybe_test_call({set_user_email_for_test, UserId, Email}, State) ->
    Reply = case lookup_user_rec_local(UserId) of
        {ok, U} ->
            U1 = U#user_rec{email = Email},
            ets:insert(?TAB_USERS, U1),
            _ = persist_user_to_engine(U1),
            ok;
        not_found ->
            {error, not_found}
    end,
    {reply, Reply, State};
handle_maybe_test_call(_Req, State) ->
    {reply, {error, unsupported}, State}.
-else.
handle_maybe_test_call(_Req, State) ->
    {reply, {error, unsupported}, State}.
-endif.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(gc_expired_sessions, #state{challenge_buckets = Buckets0} = State) ->
    NowNs = erlang:system_time(nanosecond),
    gc_expired_sessions_now(NowNs),
    gc_expired_stepups_now(NowNs),
    Cutoff = NowNs - ?CHALLENGE_WINDOW_NS,
    Buckets1 = maps:filter(
        fun(_K, TsList) ->
            lists:any(fun(T) -> T > Cutoff end, TsList)
        end,
        Buckets0
    ),
    NewTimer = erlang:send_after(?SESSION_GC_INTERVAL_MS, self(), gc_expired_sessions),
    {noreply, State#state{challenge_buckets = Buckets1, gc_timer = NewTimer}};
handle_info({auth_invalidation, Kind, Info}, State) ->
    apply_auth_invalidation(Kind, Info),
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #state{gc_timer = Timer}) ->
    case Timer of
        undefined -> ok;
        Ref -> _ = erlang:cancel_timer(Ref), ok
    end;
terminate(_Reason, _State) ->
    ok.

%%--------------------------------------------------------------------
%% Internal State Setup
%%--------------------------------------------------------------------

init_ets_tables() ->
    ensure_table(?TAB_USERS, [named_table, protected, set, {keypos, #user_rec.user_id}, {read_concurrency, true}]),
    ensure_table(?TAB_SESSIONS, [named_table, protected, set, {keypos, #session_rec.token_sha256}, {read_concurrency, true}]),
    ensure_table(?TAB_MACHINES, [named_table, protected, set, {keypos, #machine_rec.machine_id}, {read_concurrency, true}]),
    ensure_table(?TAB_CHALLENGES, [named_table, protected, set, {keypos, #challenge_rec.challenge_id}]),
    ensure_table(?TAB_META, [named_table, protected, set, {read_concurrency, true}]),
    ensure_table(?TAB_TOKENS_FILE, [named_table, protected, set, {read_concurrency, true}]),
    ensure_table(?TAB_WEB_CODES, [named_table, protected, set, {keypos, #web_code_rec.code_sha256}]),
    ensure_table(?TAB_STEPUPS, [named_table, public, set, {read_concurrency, true}, {write_concurrency, true}]),
    ok.

ensure_table(Name, Opts) ->
    case ets:whereis(Name) of
        undefined ->
            _ = ets:new(Name, Opts),
            ok;
        _ ->
            ok
    end.

load_initial_config(Opts) ->
    WotdCfg = read_wotd_toml(),
    LoginCfg = maps:get(<<"login">>, WotdCfg, #{}),
    HwReq = maps:get(
        hardware_key_for_owner_actions,
        Opts,
        application:get_env(
            wot_api,
            hardware_key_for_owner_actions,
            maps:get(<<"hardware_key_for_owner_actions">>, LoginCfg, false)
        )
    ) =:= true,
    FreshSecs = maps:get(
        hardware_login_fresh_secs,
        Opts,
        application:get_env(
            wot_api,
            hardware_login_fresh_secs,
            maps:get(<<"hardware_login_fresh_secs">>, LoginCfg, ?DEFAULT_HW_FRESH_SECS)
        )
    ),
    ets:insert(?TAB_META, {hw_policy, HwReq, FreshSecs}),
    application:set_env(wot_core, hardware_key_for_owner_actions, HwReq),
    application:set_env(wot_core, hardware_login_fresh_secs, FreshSecs),
    case ets:lookup(?TAB_META, acl_epoch) of
        [] -> ets:insert(?TAB_META, {acl_epoch, 0});
        _ -> ok
    end,
    AclsPath = case maps:get(acls_path, Opts, undefined) of
        undefined -> resolve_acls_path();
        AP -> to_string(AP)
    end,
    case tomerl:read_file(AclsPath) of
        {ok, AclsMap} when is_map(AclsMap) ->
            ets:insert(?TAB_META, {acls_map, AclsMap});
        _ ->
            ets:insert(?TAB_META, {acls_map, #{}})
    end,
    TokensPath = case maps:get(tokens_file, Opts, undefined) of
        undefined -> resolve_tokens_file_path();
        TP -> to_string(TP)
    end,
    load_tokens_file(TokensPath),
    ServerCfg = maps:get(<<"server">>, WotdCfg, #{}),
    maps:get(<<"initial_brain_owners">>, ServerCfg, []).

seed_initial_owners([]) ->
    ok;
seed_initial_owners([Entry0 | Rest]) ->
    Entry = to_bin(Entry0),
    case binary:split(Entry, <<":">>) of
        [UserId, Rest1] ->
            case binary:split(Rest1, <<":">>) of
                [Email, PubKey] ->
                    case parse_login_key(PubKey) of
                        {ok, Canonical, _, _} ->
                            Rec = #user_rec{
                                user_id = UserId,
                                display_name = UserId,
                                email = Email,
                                login_keys = [Canonical],
                                brain_owner = true,
                                disabled = false
                            },
                            case ets:lookup(?TAB_USERS, UserId) of
                                [] ->
                                    case persist_user_to_engine(Rec) of
                                        ok -> ets:insert(?TAB_USERS, Rec);
                                        _ -> ok
                                    end;
                                _ ->
                                    ok
                            end;
                        _ ->
                            ok
                    end;
                _ ->
                    ok
            end;
        _ ->
            ok
    end,
    seed_initial_owners(Rest).

load_tokens_file(Path) ->
    ets:delete_all_objects(?TAB_TOKENS_FILE),
    case file:read_file(Path) of
        {ok, Bin} ->
            Lines = binary:split(Bin, [<<"\n">>, <<"\r\n">>], [global]),
            lists:foreach(fun parse_token_line/1, Lines);
        {error, _} ->
            ok
    end.

parse_token_line(Line0) ->
    Line = string:trim(Line0),
    case Line of
        <<>> -> ok;
        <<"#", _/binary>> -> ok;
        _ ->
            case binary:split(Line, <<":">>, [global]) of
                [TokenId, ShaHex, UserId | _] ->
                    case decode_hex32(string:trim(ShaHex)) of
                        {ok, Sha32} ->
                            ets:insert(?TAB_TOKENS_FILE, {Sha32, string:trim(TokenId), string:trim(UserId)});
                        error ->
                            ok
                    end;
                _ ->
                    ok
            end
    end.

%%--------------------------------------------------------------------
%% Internal Auth & Challenge Logic
%%--------------------------------------------------------------------

do_init_brain(<<>>, _DisplayName, _Email, _LoginKeyBin) ->
    {error, path_invalid};
do_init_brain(UserId, DisplayName, Email, LoginKeyBin) ->
    HasUsersOrMachines = (ets:info(?TAB_USERS, size) > 0) orelse (ets:info(?TAB_MACHINES, size) > 0),
    case HasUsersOrMachines of
        true ->
            {error, acl_denied};
        false ->
            case parse_login_key(LoginKeyBin) of
                {error, Reason} ->
                    {error, Reason};
                {ok, CanonicalKey, _Kind, _Pub32} ->
                    %% If audit_dir is explicitly configured, fail closed when unwritable.
                    case maybe_audit_mutation(<<"init_brain">>, <<"user:", UserId/binary>>, undefined, #{<<"user_id">> => UserId, <<"email">> => Email}) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            Rec = #user_rec{
                                user_id = UserId,
                                display_name = DisplayName,
                                email = Email,
                                login_keys = [CanonicalKey],
                                brain_owner = true,
                                disabled = false
                            },
                            case persist_user_to_engine(Rec) of
                                ok ->
                                    ets:insert(?TAB_USERS, Rec),
                                    {ok, user_to_map(Rec)};
                                {error, _} = PersistErr ->
                                    PersistErr
                            end
                    end
            end
    end.

do_auth_challenge(UserId, PubKeyBin, PeerIp, #state{challenge_buckets = Buckets0} = State) ->
    NowNs = erlang:system_time(nanosecond),
    case check_challenge_rate_limit(UserId, PeerIp, NowNs, Buckets0) of
        {rate_limited, Buckets1} ->
            {{error, {lease_rejected, <<"too many auth challenges; retry shortly">>}}, State#state{challenge_buckets = Buckets1}};
        {ok, Buckets1} ->
            State1 = State#state{challenge_buckets = Buckets1},
            case UserId =:= <<"@brain">> of
                true ->
                    {{error, unauthenticated}, State1};
                false ->
                    Res = case lookup_user_rec_local(UserId) of
                        not_found ->
                            {error, unauthenticated};
                        {ok, #user_rec{disabled = true}} ->
                            {error, unauthenticated};
                        {ok, #user_rec{login_keys = StoredKeys}} ->
                            case match_user_login_key(PubKeyBin, StoredKeys) of
                                error ->
                                    {error, unauthenticated};
                                {ok, MatchedStoredKey} ->
                                    case current_brain_spki() of
                                        {error, _} ->
                                            {error, brain_unreachable};
                                        {ok, {SpkiRaw, SpkiHex}} ->
                                            Nonce = crypto:strong_rand_bytes(32),
                                            NonceB64 = base64:encode(Nonce),
                                            ChallengeId = hex_encode(crypto:strong_rand_bytes(16)),
                                            ExpNs = NowNs + ?CHALLENGE_TTL_NS,
                                            prune_challenges(NowNs),
                                            Rec = #challenge_rec{
                                                challenge_id = ChallengeId,
                                                user_id = UserId,
                                                pubkey_input = PubKeyBin,
                                                matched_stored_key = MatchedStoredKey,
                                                brain_spki_raw = SpkiRaw,
                                                brain_spki_hex = SpkiHex,
                                                nonce = Nonce,
                                                nonce_b64 = NonceB64,
                                                exp_ns = ExpNs
                                            },
                                            ets:insert(?TAB_CHALLENGES, Rec),
                                            {ok, #{
                                                <<"challenge_id">> => ChallengeId,
                                                <<"nonce_b64">> => NonceB64,
                                                <<"brain_spki_sha256">> => SpkiHex,
                                                <<"exp_ns">> => ExpNs
                                            }}
                                    end
                            end
                    end,
                    {Res, State1}
            end
    end.

prune_challenges(NowNs) ->
    _ = ets:select_delete(?TAB_CHALLENGES, [
        {{challenge_rec, '_', '_', '_', '_', '_', '_', '_', '_', '$1'}, [{'=<', '$1', NowNs}], [true]}
    ]),
    Size = ets:info(?TAB_CHALLENGES, size),
    case is_integer(Size) andalso Size >= ?MAX_CHALLENGES of
        true ->
            All = ets:tab2list(?TAB_CHALLENGES),
            Sorted = lists:sort(fun(A, B) -> A#challenge_rec.exp_ns =< B#challenge_rec.exp_ns end, All),
            ToDrop = Size - ?MAX_CHALLENGES + 1,
            lists:foreach(
                fun(C) -> ets:delete(?TAB_CHALLENGES, C#challenge_rec.challenge_id) end,
                lists:sublist(Sorted, ToDrop)
            );
        false ->
            ok
    end.

do_auth_verify(ChallengeId, PubKeyBin, SigBin) ->
    NowNs = erlang:system_time(nanosecond),
    case ets:take(?TAB_CHALLENGES, ChallengeId) of
        [] ->
            {error, unauthenticated};
        [#challenge_rec{user_id = <<"@brain">>}] ->
            {error, unauthenticated};
        [#challenge_rec{exp_ns = ExpNs}] when NowNs >= ExpNs ->
            {error, unauthenticated};
        [#challenge_rec{} = Chal] ->
            case keys_equivalent(PubKeyBin, Chal#challenge_rec.pubkey_input) of
                false ->
                    {error, unauthenticated};
                true ->
                    case lookup_user_rec_local(Chal#challenge_rec.user_id) of
                        not_found ->
                            {error, unauthenticated};
                        {ok, #user_rec{disabled = true}} ->
                            {error, unauthenticated};
                        {ok, #user_rec{login_keys = Keys} = User} ->
                            case match_user_login_key(PubKeyBin, Keys) of
                                error ->
                                    {error, unauthenticated};
                                {ok, ActiveStoredKey} ->
                                    case verify_challenge_signature(Chal, PubKeyBin, SigBin) of
                                        {error, _} ->
                                            {error, unauthenticated};
                                        {ok, HwFlags} ->
                                            mint_user_session(User, ActiveStoredKey, HwFlags, NowNs)
                                    end
                            end
                    end
            end
    end.

mint_user_session(#user_rec{user_id = UserId}, StoredKey, HwFlags, LoginNs) ->
    SessionId = <<"u_", (hex_encode(crypto:strong_rand_bytes(8)))/binary>>,
    Token = <<"wot_usr_", (hex_encode(crypto:strong_rand_bytes(32)))/binary>>,
    TokenSha = crypto:hash(sha256, Token),
    KeyFp = crypto:hash(sha256, StoredKey),
    ExpiresNs = LoginNs + ?DEFAULT_SESSION_TTL_NS,
    Grant = wot_grant:full_user_grant(),
    Rec = #session_rec{
        token_sha256 = TokenSha,
        session_id = SessionId,
        principal_kind = user,
        user_id = UserId,
        via = [],
        grant = Grant,
        expires_ns = ExpiresNs,
        revoked = false,
        login_key_fp = KeyFp,
        login_ns = LoginNs,
        hw_flags = HwFlags,
        parent_sha256 = undefined,
        auth_method_u8 = 0,
        channel_u8 = 0
    },
    case wot_audit:log_event(<<"auth_login">>, <<"user:", UserId/binary>>, undefined, #{<<"hw_flags">> => HwFlags, <<"session_id">> => SessionId}) of
        {error, audit_failed} = Err ->
            Err;
        ok ->
            case persist_session_to_engine(Rec) of
                ok ->
                    ets:insert(?TAB_SESSIONS, Rec),
                    {ok, #{
                        <<"session_token">> => Token,
                        <<"expires_ns">> => ExpiresNs,
                        <<"hw_flags">> => HwFlags
                    }};
                {error, _} = PersistErr ->
                    PersistErr
            end
    end.

do_mint_delegated(ParentCtx, NarrowedGrant, TtlSecs) ->
    NowNs = erlang:system_time(nanosecond),
    ParentExp = maps:get(expires_ns, ParentCtx, NowNs + ?DEFAULT_SESSION_TTL_NS),
    case NowNs >= ParentExp of
        true ->
            {error, unauthenticated};
        false ->
            ChildExp = min(ParentExp, NowNs + TtlSecs * 1000000000),
            SessionId = <<"s_", (hex_encode(crypto:strong_rand_bytes(8)))/binary>>,
            Token = <<"wot_agt_", (hex_encode(crypto:strong_rand_bytes(32)))/binary>>,
            TokenSha = crypto:hash(sha256, Token),
            ParentVia = maps:get(via, ParentCtx, []),
            ChildVia = ParentVia ++ [{agent_session, SessionId}],
            UserId = maps:get(user_id, ParentCtx),
            KeyFp = maps:get(login_key_fp, ParentCtx, <<0:256>>),
            LoginNs = maps:get(login_ns, ParentCtx, NowNs),
            HwFlags = maps:get(hw_flags, ParentCtx, 0),
            ParentSha = maps:get(token_sha256, ParentCtx, undefined),
            AuthMethodU8 = maps:get(auth_method_u8, ParentCtx, 0),
            Rec = #session_rec{
                token_sha256 = TokenSha,
                session_id = SessionId,
                principal_kind = agent_session,
                user_id = UserId,
                via = ChildVia,
                grant = NarrowedGrant#{allow_owners_approval => false},
                expires_ns = ChildExp,
                revoked = false,
                login_key_fp = KeyFp,
                login_ns = LoginNs,
                hw_flags = HwFlags,
                parent_sha256 = ParentSha,
                auth_method_u8 = AuthMethodU8,
                channel_u8 = 2
            },
            IsMutating = maps:get(profile, NarrowedGrant) =/= read_only
                andalso maps:get(rw, NarrowedGrant) =/= [],
            AuditRes = case IsMutating of
                true ->
                    wot_audit:log_event(
                        <<"session_delegate">>,
                        principal_string(ParentCtx),
                        undefined,
                        #{<<"session_id">> => SessionId, <<"ttl_secs">> => TtlSecs}
                    );
                false ->
                    _ = wot_audit:log_event(
                        <<"session_delegate_ro">>,
                        principal_string(ParentCtx),
                        undefined,
                        #{<<"session_id">> => SessionId, <<"ttl_secs">> => TtlSecs}
                    ),
                    ok
            end,
            case AuditRes of
                {error, audit_failed} = Err ->
                    Err;
                ok ->
                    case persist_session_to_engine(Rec) of
                        ok ->
                            ets:insert(?TAB_SESSIONS, Rec),
                            {ok, #{
                                <<"session_token">> => Token,
                                <<"session_id">> => SessionId,
                                <<"expires_ns">> => ChildExp
                            }};
                        {error, _} = PersistErr ->
                            PersistErr
                    end
            end
    end.

%%--------------------------------------------------------------------
%% Signature & SSHSIG Verification (`ed25519` and `sk-ssh-ed25519`)
%%--------------------------------------------------------------------

verify_challenge_signature(#challenge_rec{} = Chal, PubKeyBin, SigBin) ->
    CandidateMsgs = candidate_challenge_messages(Chal),
    case is_sshsig_payload(SigBin) of
        true ->
            verify_sshsig_any(PubKeyBin, SigBin, CandidateMsgs);
        false ->
            case parse_login_key(PubKeyBin) of
                {ok, _Canon, ed25519, RawPub32} ->
                    case extract_raw_ed25519_sig(SigBin) of
                        {ok, RawSig64} ->
                            case lists:any(
                                fun(Msg) ->
                                    crypto:verify(eddsa, none, Msg, RawSig64, [RawPub32, ed25519])
                                end,
                                CandidateMsgs
                            ) of
                                true -> {ok, 0};
                                false -> {error, bad_signature}
                            end;
                        error ->
                            {error, bad_signature}
                    end;
                _ ->
                    %% `sk-ssh-ed25519@openssh.com` MUST sign via SSHSIG (`wot-login-v1`).
                    {error, bad_signature}
            end
    end.

candidate_challenge_messages(#challenge_rec{} = C) ->
    CborRawSpki = build_signin_tuple_cbor(
        ?AUTH_DOMAIN,
        C#challenge_rec.brain_spki_raw,
        C#challenge_rec.user_id,
        C#challenge_rec.pubkey_input,
        C#challenge_rec.nonce,
        C#challenge_rec.exp_ns
    ),
    CborHexSpki = build_signin_tuple_cbor(
        ?AUTH_DOMAIN,
        C#challenge_rec.brain_spki_hex,
        C#challenge_rec.user_id,
        C#challenge_rec.pubkey_input,
        C#challenge_rec.nonce,
        C#challenge_rec.exp_ns
    ),
    PubUtf8 = case unicode:characters_to_binary(C#challenge_rec.pubkey_input, utf8, utf8) of
        B when is_binary(B) -> B;
        _ -> base64:encode(C#challenge_rec.pubkey_input)
    end,
    CliJsonTuple = iolist_to_binary(json:encode([
        ?AUTH_DOMAIN,
        C#challenge_rec.brain_spki_hex,
        C#challenge_rec.user_id,
        PubUtf8,
        C#challenge_rec.nonce_b64,
        C#challenge_rec.challenge_id
    ])),
    [
        CborRawSpki,
        crypto:hash(sha256, CborRawSpki),
        CborHexSpki,
        crypto:hash(sha256, CborHexSpki),
        CliJsonTuple
    ].

is_sshsig_payload(<<"-----BEGIN SSH SIGNATURE-----", _/binary>>) ->
    true;
is_sshsig_payload(<<"SSHSIG", _/binary>>) ->
    true;
is_sshsig_payload(Bin) when is_binary(Bin) ->
    Trimmed = trim_ascii(Bin),
    case Trimmed of
        <<"-----BEGIN SSH SIGNATURE-----", _/binary>> ->
            true;
        <<"SSHSIG", _/binary>> ->
            true;
        _ ->
            try base64:decode(Trimmed) of
                Decoded ->
                    DTrim = trim_ascii(Decoded),
                    case DTrim of
                        <<"-----BEGIN SSH SIGNATURE-----", _/binary>> -> true;
                        <<"SSHSIG", _/binary>> -> true;
                        _ -> false
                    end
            catch
                _:_ -> false
            end
    end.

verify_sshsig_any(_PubKeyBin, _SigBin, []) ->
    {error, bad_sshsig};
verify_sshsig_any(PubKeyBin, SigBin, [Msg | Rest]) ->
    case verify_one_sshsig(PubKeyBin, Msg, SigBin) of
        {ok, Flags} -> {ok, Flags};
        {error, _} -> verify_sshsig_any(PubKeyBin, SigBin, Rest)
    end.

verify_one_sshsig(PubKeyBin, Msg, SigBin) ->
    case whereis(wot_engine_port) of
        Pid when is_pid(Pid) ->
            SigWire = case unicode:characters_to_binary(SigBin, utf8, utf8) of
                SigBin -> SigBin;
                _ -> base64:encode(SigBin)
            end,
            PubUtf8 = case unicode:characters_to_binary(PubKeyBin, utf8, utf8) of
                PB when is_binary(PB) -> PB;
                _ -> base64:encode(PubKeyBin)
            end,
            Req = #{
                <<"op">> => <<"sshsig_verify">>,
                <<"pubkey">> => PubUtf8,
                <<"namespace">> => ?LOGIN_NAMESPACE,
                <<"message">> => base64:encode(Msg),
                <<"sig">> => SigWire
            },
            case wot_port:call(Pid, Req, <<>>, 5000) of
                {ok, #{<<"ok">> := true, <<"data">> := #{<<"ok">> := true, <<"flags">> := Flags}}, _, _} ->
                    {ok, Flags};
                {ok, _, _, _} ->
                    {error, sshsig_rejected};
                {error, _} ->
                    verify_sshsig_erlang(PubKeyBin, ?LOGIN_NAMESPACE, Msg, SigBin)
            end;
        undefined ->
            verify_sshsig_erlang(PubKeyBin, ?LOGIN_NAMESPACE, Msg, SigBin)
    end.

%% Pure-Erlang OpenSSH SSHSIG verifier (`ssh-ed25519` and `sk-ssh-ed25519@openssh.com`,
%% `PROTOCOL.sshsig` + `PROTOCOL.u2f`) used when `wot_engine_port` is not running.
verify_sshsig_erlang(PubKeyOpenSsh, ExpectedNs, Message, SigInput) ->
    try
        {ok, ExpectedPubBlob} = decode_openssh_pubkey_blob(PubKeyOpenSsh),
        RawSshSig = decode_sshsig_wire_bytes(SigInput),
        <<"SSHSIG",
          1:32/big,
          PubLen:32/big, EmbPubBlob:PubLen/binary,
          NsLen:32/big, Namespace:NsLen/binary,
          ResLen:32/big, Reserved:ResLen/binary,
          HashLen:32/big, HashAlg:HashLen/binary,
          SigLen:32/big, SigBlob:SigLen/binary>> = RawSshSig,
        true = (Namespace =:= ExpectedNs),
        {ErlHashAlg, ExpectedHashBytes} = case HashAlg of
            <<"sha256">> -> {sha256, 32};
            <<"sha512">> -> {sha512, 64}
        end,
        true = crypto:hash_equals(ExpectedPubBlob, EmbPubBlob),
        MsgHash = crypto:hash(ErlHashAlg, Message),
        ExpectedHashBytes = byte_size(MsgHash),
        InnerSigned = <<
            "SSHSIG",
            NsLen:32/big, Namespace/binary,
            ResLen:32/big, Reserved/binary,
            HashLen:32/big, HashAlg/binary,
            ExpectedHashBytes:32/big, MsgHash/binary
        >>,
        verify_sshsig_alg(EmbPubBlob, SigBlob, InnerSigned)
    catch
        _:_ -> {error, bad_sshsig}
    end.

verify_sshsig_alg(
    <<11:32/big, "ssh-ed25519", 32:32/big, Pub32:32/binary>>,
    <<11:32/big, "ssh-ed25519", 64:32/big, Sig64:64/binary>>,
    InnerSigned
) ->
    case crypto:verify(eddsa, none, InnerSigned, Sig64, [Pub32, ed25519]) of
        true -> {ok, 0};
        false -> {error, bad_sshsig}
    end;
verify_sshsig_alg(
    <<26:32/big, "sk-ssh-ed25519@openssh.com", 32:32/big, Pub32:32/binary, AppLen:32/big, App:AppLen/binary>>,
    SigBlob,
    InnerSigned
) ->
    {Sig64, Flags, Counter} = unpack_sk_sig_blob(SigBlob),
    AppHash = crypto:hash(sha256, App),
    InnerHash = crypto:hash(sha256, InnerSigned),
    SkPayload = <<AppHash:32/binary, Flags:8, Counter:32/big, InnerHash:32/binary>>,
    case crypto:verify(eddsa, none, SkPayload, Sig64, [Pub32, ed25519]) of
        true -> {ok, Flags};
        false -> {error, bad_sshsig}
    end;
verify_sshsig_alg(_, _, _) ->
    {error, bad_sshsig}.

unpack_sk_sig_blob(<<26:32/big, "sk-ssh-ed25519@openssh.com", 64:32/big, Sig64:64/binary, Flags:8, Counter:32/big>>) ->
    {Sig64, Flags, Counter};
unpack_sk_sig_blob(<<26:32/big, "sk-ssh-ed25519@openssh.com", 69:32/big, Sig64:64/binary, Flags:8, Counter:32/big>>) ->
    {Sig64, Flags, Counter}.

decode_sshsig_wire_bytes(Input) ->
    Trimmed = trim_ascii(Input),
    case Trimmed of
        <<"-----BEGIN SSH SIGNATURE-----", _/binary>> ->
            decode_pem_body(Trimmed);
        <<"SSHSIG", _/binary>> ->
            Trimmed;
        _ ->
            Decoded = base64:decode(Trimmed),
            DTrim = trim_ascii(Decoded),
            case DTrim of
                <<"-----BEGIN SSH SIGNATURE-----", _/binary>> -> decode_pem_body(DTrim);
                <<"SSHSIG", _/binary>> -> DTrim
            end
    end.

decode_pem_body(Pem) ->
    Lines = binary:split(Pem, [<<"\n">>, <<"\r\n">>], [global]),
    BodyLines = [
        trim_ascii(L)
        || L <- Lines,
           byte_size(trim_ascii(L)) > 0,
           not lists:prefix("-----", binary_to_list(trim_ascii(L)))
    ],
    base64:decode(iolist_to_binary(BodyLines)).

extract_raw_ed25519_sig(Sig) when is_binary(Sig), byte_size(Sig) =:= 64 ->
    {ok, Sig};
extract_raw_ed25519_sig(Sig) when is_binary(Sig), byte_size(Sig) =:= 128 ->
    case decode_hex(Sig) of
        {ok, B} when byte_size(B) =:= 64 -> {ok, B};
        _ -> error
    end;
extract_raw_ed25519_sig(Sig) when is_binary(Sig) ->
    try base64:decode(trim_ascii(Sig)) of
        B when byte_size(B) =:= 64 -> {ok, B};
        _ -> error
    catch
        _:_ -> error
    end.

%%--------------------------------------------------------------------
%% Key Parsing & Session Chain Validation
%%--------------------------------------------------------------------

parse_login_key(KeyBin) when is_binary(KeyBin), byte_size(KeyBin) =:= 32 ->
    {ok, KeyBin, ed25519, KeyBin};
parse_login_key(KeyBin0) when is_binary(KeyBin0) ->
    Trimmed = trim_ascii(KeyBin0),
    case Trimmed of
        <<"ssh-ed25519 ", _/binary>> ->
            case decode_openssh_pubkey_blob(Trimmed) of
                {ok, <<11:32/big, "ssh-ed25519", 32:32/big, Pub32:32/binary>>} ->
                    {ok, Trimmed, ed25519, Pub32};
                _ ->
                    {error, path_invalid}
            end;
        <<"sk-ssh-ed25519@openssh.com ", _/binary>> ->
            case decode_openssh_pubkey_blob(Trimmed) of
                {ok, <<26:32/big, "sk-ssh-ed25519@openssh.com", 32:32/big, Pub32:32/binary, _/binary>>} ->
                    {ok, Trimmed, sk_ed25519, Pub32};
                _ ->
                    {error, path_invalid}
            end;
        _ when byte_size(Trimmed) =:= 64 ->
            case decode_hex32(Trimmed) of
                {ok, Pub32} -> {ok, Pub32, ed25519, Pub32};
                error -> try_base64_key32(Trimmed)
            end;
        _ ->
            try_base64_key32(Trimmed)
    end;
parse_login_key(_) ->
    {error, path_invalid}.

try_base64_key32(Trimmed) ->
    try base64:decode(Trimmed) of
        Pub32 when byte_size(Pub32) =:= 32 -> {ok, Pub32, ed25519, Pub32};
        _ -> {error, path_invalid}
    catch
        _:_ -> {error, path_invalid}
    end.

decode_openssh_pubkey_blob(Line0) ->
    Parts = [P || P <- binary:split(trim_ascii(Line0), [<<" ">>, <<"\t">>], [global]), P =/= <<>>],
    case Parts of
        [_Alg, B64 | _] ->
            try
                {ok, base64:decode(B64)}
            catch
                _:_ -> error
            end;
        _ ->
            error
    end.

match_user_login_key(CandidateKey, StoredKeys) ->
    case parse_login_key(CandidateKey) of
        {error, _} ->
            error;
        {ok, _CandCanon, CandKind, CandPub32} ->
            find_matching_stored_key(CandKind, CandPub32, StoredKeys)
    end.

find_matching_stored_key(_CandKind, _CandPub32, []) ->
    error;
find_matching_stored_key(CandKind, CandPub32, [Stored | Rest]) ->
    case parse_login_key(Stored) of
        {ok, _, CandKind, StoredPub32} ->
            case crypto:hash_equals(CandPub32, StoredPub32) of
                true -> {ok, Stored};
                false -> find_matching_stored_key(CandKind, CandPub32, Rest)
            end;
        _ ->
            find_matching_stored_key(CandKind, CandPub32, Rest)
    end.

keys_equivalent(KeyA, KeyB) ->
    case {parse_login_key(KeyA), parse_login_key(KeyB)} of
        {{ok, _, Kind, PubA}, {ok, _, Kind, PubB}} ->
            crypto:hash_equals(PubA, PubB);
        _ ->
            false
    end.

validate_session_chain(#session_rec{user_id = <<"@brain">>}, _NowNs, _Visited) ->
    {error, unauthenticated};
validate_session_chain(#session_rec{revoked = true}, _NowNs, _Visited) ->
    {error, unauthenticated};
validate_session_chain(#session_rec{expires_ns = Exp}, NowNs, _Visited) when NowNs >= Exp ->
    {error, unauthenticated};
validate_session_chain(#session_rec{token_sha256 = Sha} = Rec, NowNs, Visited) ->
    case lookup_user_rec(Rec#session_rec.user_id) of
        not_found ->
            {error, unauthenticated};
        {ok, #user_rec{disabled = true}} ->
            {error, unauthenticated};
        {ok, #user_rec{login_keys = Keys} = User} ->
            CredOk = case Rec#session_rec.auth_method_u8 of
                1 -> webauthn_cred_active(User#user_rec.user_id, Rec#session_rec.login_key_fp);
                0 -> key_fp_still_valid(Rec#session_rec.login_key_fp, Keys);
                _ -> false
            end,
            case CredOk of
                false ->
                    {error, unauthenticated};
                true ->
                    case validate_ancestors(Rec#session_rec.parent_sha256, NowNs, [Sha | Visited]) of
                        {error, _} = Err ->
                            Err;
                        {ok, AncestorGrant} ->
                            EffGrant0 = wot_grant:attenuate(AncestorGrant, Rec#session_rec.grant),
                            EffGrant = case Rec#session_rec.principal_kind of
                                user when Rec#session_rec.via =:= [] ->
                                    EffGrant0#{allow_owners_approval => true};
                                _ ->
                                    EffGrant0#{allow_owners_approval => false}
                            end,
                            {ok, #{
                                principal_kind => Rec#session_rec.principal_kind,
                                session_id => Rec#session_rec.session_id,
                                token_sha256 => Sha,
                                user_id => User#user_rec.user_id,
                                user_name => User#user_rec.display_name,
                                user_email => User#user_rec.email,
                                brain_owner => User#user_rec.brain_owner,
                                via => Rec#session_rec.via,
                                grant => EffGrant,
                                expires_ns => Rec#session_rec.expires_ns,
                                login_key_fp => Rec#session_rec.login_key_fp,
                                login_ns => Rec#session_rec.login_ns,
                                hw_flags => Rec#session_rec.hw_flags,
                                auth_method_u8 => Rec#session_rec.auth_method_u8,
                                channel_u8 => Rec#session_rec.channel_u8,
                                source => session
                            }}
                    end
            end
    end.

validate_ancestors(undefined, _NowNs, _Visited) ->
    {ok, wot_grant:full_user_grant()};
validate_ancestors(ParentSha, NowNs, Visited) ->
    case lists:member(ParentSha, Visited) of
        true ->
            {error, unauthenticated};
        false ->
            case lookup_session_by_hash(ParentSha) of
                not_found ->
                    {error, unauthenticated};
                {ok, #session_rec{revoked = true}} ->
                    {error, unauthenticated};
                {ok, #session_rec{expires_ns = Exp}} when NowNs >= Exp ->
                    {error, unauthenticated};
                {ok, ParentRec} ->
                    case validate_ancestors(ParentRec#session_rec.parent_sha256, NowNs, [ParentSha | Visited]) of
                        {error, _} = Err ->
                            Err;
                        {ok, UpperGrant} ->
                            {ok, merge_parent_child_grant(UpperGrant, ParentRec)}
                    end
            end
    end.

merge_parent_child_grant(UpperGrant, #session_rec{principal_kind = user, via = [], grant = G}) ->
    (wot_grant:attenuate(UpperGrant, G))#{allow_owners_approval => true};
merge_parent_child_grant(UpperGrant, #session_rec{grant = G}) ->
    wot_grant:attenuate(UpperGrant, G).

key_fp_still_valid(Fp, Keys) when is_binary(Fp), byte_size(Fp) =:= 32, is_list(Keys) ->
    lists:any(
        fun(K) ->
            is_binary(K) andalso crypto:hash_equals(crypto:hash(sha256, K), Fp)
        end,
        Keys
    );
key_fp_still_valid(_Fp, _Keys) ->
    false.

ctx_key_fp_still_valid(<<0:256>>, _Keys, #{source := tokens_file}, _UserId) ->
    true;
ctx_key_fp_still_valid(Fp, _Keys, #{auth_method_u8 := 1}, UserId) ->
    webauthn_cred_active(UserId, Fp);
ctx_key_fp_still_valid(Fp, Keys, _Ctx, _UserId) ->
    key_fp_still_valid(Fp, Keys).

authenticate_tokens_file_entry(TokenSha) ->
    case ets:lookup(?TAB_TOKENS_FILE, TokenSha) of
        [{TokenSha, TokenId, UserId}] ->
            case lookup_user_rec(UserId) of
                {ok, #user_rec{disabled = true}} ->
                    {error, unauthenticated};
                UserOpt ->
                    {Name, Email} = case UserOpt of
                        {ok, U} -> {U#user_rec.display_name, U#user_rec.email};
                        not_found -> {UserId, <<UserId/binary, "@wot.local">>}
                    end,
                    NowNs = erlang:system_time(nanosecond),
                    Grant = (wot_grant:full_user_grant())#{allow_owners_approval => false},
                    {ok, #{
                        principal_kind => agent_session,
                        session_id => TokenId,
                        user_id => UserId,
                        user_name => Name,
                        user_email => Email,
                        via => [{agent_session, TokenId}],
                        grant => Grant,
                        expires_ns => NowNs + ?DEFAULT_SESSION_TTL_NS,
                        login_key_fp => <<0:256>>,
                        login_ns => NowNs,
                        hw_flags => 0,
                        source => tokens_file
                    }}
            end;
        [] ->
            {error, unauthenticated}
    end.

%%--------------------------------------------------------------------
%% User, Machine & ACL Mutations
%%--------------------------------------------------------------------

handle_user_add(_CallerStr, <<>>, _DisplayName, _Email, _LoginKeyBin, _BrainOwner) ->
    {error, path_invalid};
handle_user_add(_CallerStr, <<"@brain">>, _DisplayName, _Email, _LoginKeyBin, _BrainOwner) ->
    {error, path_invalid};
handle_user_add(CallerStr, UserId, DisplayName, Email, LoginKeyBin, BrainOwner) ->
    case lookup_user_rec_local(UserId) of
        {ok, _Existing} ->
            {error, cas_mismatch};
        not_found ->
            case parse_login_key(LoginKeyBin) of
                {error, Reason} ->
                    {error, Reason};
                {ok, CanonicalKey, _Kind, _Pub32} ->
                    Rec = #user_rec{
                        user_id = UserId,
                        display_name = DisplayName,
                        email = Email,
                        login_keys = [CanonicalKey],
                        brain_owner = BrainOwner,
                        disabled = false
                    },
                    case wot_audit:log_event(<<"user_add">>, CallerStr, undefined, #{<<"user_id">> => UserId, <<"email">> => Email, <<"brain_owner">> => BrainOwner}) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            case persist_user_to_engine(Rec) of
                                ok ->
                                    ets:insert(?TAB_USERS, Rec),
                                    {ok, user_to_map(Rec)};
                                {error, _} = PersistErr ->
                                    PersistErr
                            end
                    end
            end
    end.

handle_user_set_login_key(CallerStr, TargetUserId, NewLoginKeyBin) ->
    case lookup_user_rec_local(TargetUserId) of
        not_found ->
            {error, not_found};
        {ok, User} ->
            case parse_login_key(NewLoginKeyBin) of
                {error, Reason} ->
                    {error, Reason};
                {ok, CanonicalKey, _Kind, _Pub32} ->
                    NewFp = crypto:hash(sha256, CanonicalKey),
                    case wot_audit:log_event(<<"user_set_login_key">>, CallerStr, undefined, #{<<"user_id">> => TargetUserId, <<"new_key_fp">> => hex_encode(NewFp)}) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            Updated = User#user_rec{login_keys = [CanonicalKey]},
                            case persist_user_to_engine(Updated) of
                                ok ->
                                    ets:insert(?TAB_USERS, Updated),
                                    revoke_sessions_with_replaced_keys(TargetUserId, NewFp),
                                    broadcast_auth_invalidation(user_updated, #{<<"user_id">> => TargetUserId}),
                                    {ok, #{<<"user_id">> => TargetUserId, <<"revoked_old_sessions">> => true}};
                                {error, _} = PersistErr ->
                                    PersistErr
                            end
                    end
            end
    end.

revoke_sessions_with_replaced_keys(UserId, ActiveFp) ->
    ToRevoke = ets:foldl(
        fun(#session_rec{user_id = U, login_key_fp = Fp, auth_method_u8 = 0} = S, Acc) ->
            case U =:= UserId andalso Fp =/= ActiveFp of
                true -> [S#session_rec{revoked = true} | Acc];
                false -> Acc
            end;
           (_, Acc) ->
            Acc
        end,
        [],
        ?TAB_SESSIONS
    ),
    lists:foreach(
        fun(S) ->
            case persist_session_to_engine(S) of
                ok -> ets:insert(?TAB_SESSIONS, S);
                _ -> ok
            end
        end,
        ToRevoke
    ).

handle_user_disable(CallerStr, TargetUserId) ->
    case lookup_user_rec_local(TargetUserId) of
        not_found ->
            {error, not_found};
        {ok, User} ->
            case wot_audit:log_event(<<"user_disable">>, CallerStr, undefined, #{<<"user_id">> => TargetUserId}) of
                {error, audit_failed} = Err ->
                    Err;
                ok ->
                    Updated = User#user_rec{disabled = true},
                    case persist_user_to_engine(Updated) of
                        ok ->
                            ets:insert(?TAB_USERS, Updated),
                            broadcast_auth_invalidation(user_updated, #{<<"user_id">> => TargetUserId}),
                            {ok, #{<<"user_id">> => TargetUserId, <<"disabled">> => true}};
                        {error, _} = PersistErr ->
                            PersistErr
                    end
            end
    end.

handle_machine_pair(_CallerStr, _PairedBy, <<>>, _DevicePubKeyBin, _Caps) ->
    {error, path_invalid};
handle_machine_pair(CallerStr, PairedBy, MachineId, DevicePubKeyBin, Capabilities0) ->
    case parse_login_key(DevicePubKeyBin) of
        {ok, _Canon, ed25519, Pub32} ->
            case normalize_capabilities(Capabilities0) of
                {error, Reason} ->
                    {error, Reason};
                {ok, Caps} ->
                    NowNs = erlang:system_time(nanosecond),
                    Rec = #machine_rec{
                        machine_id = MachineId,
                        device_pubkey = Pub32,
                        capabilities = Caps,
                        paired_by_user_id = PairedBy,
                        paired_ns = NowNs,
                        revoked = false
                    },
                    case wot_audit:log_event(<<"machine_pair">>, CallerStr, undefined, #{<<"machine_id">> => MachineId, <<"capabilities">> => Caps}) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            case persist_machine_to_engine(Rec) of
                                ok ->
                                    ets:insert(?TAB_MACHINES, Rec),
                                    maybe_register_wot_place(Rec),
                                    {ok, machine_to_map(Rec)};
                                {error, _} = PersistErr ->
                                    PersistErr
                            end
                    end
            end;
        _ ->
            {error, path_invalid}
    end.

handle_machine_revoke(CallerStr, MachineId) ->
    case lookup_machine_rec_local(MachineId) of
        not_found ->
            {error, not_found};
        {ok, Rec} ->
            case wot_audit:log_event(<<"machine_revoke">>, CallerStr, undefined, #{<<"machine_id">> => MachineId}) of
                {error, audit_failed} = Err ->
                    Err;
                ok ->
                    Updated = Rec#machine_rec{revoked = true},
                    case persist_machine_to_engine(Updated) of
                        ok ->
                            ets:insert(?TAB_MACHINES, Updated),
                            broadcast_auth_invalidation(machine_updated, #{<<"machine_id">> => MachineId}),
                            {ok, #{<<"machine_id">> => MachineId, <<"revoked">> => true}};
                        {error, _} = PersistErr ->
                            PersistErr
                    end
            end
    end.

handle_reload_acls(CallerStr, AclsPath) ->
    case file:read_file(AclsPath) of
        {error, ReadReason} ->
            {error, {acls_parse_failed, ReadReason}};
        {ok, AclsToml} ->
            case tomerl:read_file(AclsPath) of
                {ok, AclsMap} when is_map(AclsMap) ->
                    case reload_engine_acls(AclsToml) of
                        {error, _} = EngineErr ->
                            EngineErr;
                        {ok, EngineEpoch} ->
                            NewEpoch = max(get_acl_epoch() + 1, EngineEpoch),
                            case wot_audit:log_event(
                                <<"acl_reload">>,
                                CallerStr,
                                undefined,
                                #{<<"acls_path">> => to_bin(AclsPath), <<"acl_epoch">> => NewEpoch}
                            ) of
                                {error, audit_failed} = Err ->
                                    Err;
                                ok ->
                                    case kv_persist_put(
                                        <<"purge_epochs">>,
                                        <<0:8, "wot_auth_acl_epoch">>,
                                        wot_cbor:encode(NewEpoch)
                                    ) of
                                        ok ->
                                            ets:insert(?TAB_META, {acls_map, AclsMap}),
                                            ets:insert(?TAB_META, {acl_epoch, NewEpoch}),
                                            DomainHash = wot_ref:format_blake3(acl_domain_hash(<<>>, <<>>)),
                                            broadcast_auth_invalidation(acl_reloaded, #{
                                                <<"acl_epoch">> => NewEpoch,
                                                <<"acls_map">> => AclsMap
                                            }),
                                            {ok, #{
                                                <<"acl_epoch">> => NewEpoch,
                                                <<"reloaded">> => true,
                                                <<"acl_domain_hash">> => DomainHash
                                            }};
                                        {error, _} = PersistErr ->
                                            PersistErr
                                    end
                            end
                    end;
                {error, Reason} ->
                    {error, {acls_parse_failed, Reason}}
            end
    end.

reload_engine_acls(AclsToml) ->
    case whereis(wot_engine_port) of
        undefined ->
            {ok, 0};
        Port ->
            Req = #{
                <<"op">> => <<"reload_acls">>,
                <<"acls_toml">> => AclsToml
            },
            case wot_port:call(Port, Req, <<>>, 5000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
                    {ok, maps:get(<<"acl_epoch">>, Data, 0)};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, Err};
                {error, _} = Err ->
                    Err
            end
    end.

normalize_capabilities(Caps0) when is_list(Caps0) ->
    Mapped = lists:map(
        fun
            (host) -> {ok, <<"host">>};
            (<<"host">>) -> {ok, <<"host">>};
            ("host") -> {ok, <<"host">>};
            (sign_results) -> {ok, <<"sign_results">>};
            (<<"sign_results">>) -> {ok, <<"sign_results">>};
            ("sign_results") -> {ok, <<"sign_results">>};
            (_) -> error
        end,
        Caps0
    ),
    case lists:member(error, Mapped) of
        true ->
            {error, capability_missing};
        false ->
            Clean = lists:usort([C || {ok, C} <- Mapped]),
            case Clean of
                [] -> {error, capability_missing};
                _ -> {ok, Clean}
            end
    end;
normalize_capabilities(_) ->
    {error, capability_missing}.

%%--------------------------------------------------------------------
%% Owner Scope, Hardware Freshness & ACL Evaluation Helpers
%%--------------------------------------------------------------------

ensure_active_user_ctx(CallerCtx) ->
    NowNs = erlang:system_time(nanosecond),
    case maps:get(token_sha256, CallerCtx, undefined) of
        Sha when is_binary(Sha), byte_size(Sha) =:= 32 ->
            case lookup_session_by_hash(Sha) of
                {ok, SessRec} ->
                    case validate_session_chain(SessRec, NowNs, []) of
                        {ok, FreshCtx} ->
                            {ok, U} = lookup_user_rec(maps:get(user_id, FreshCtx)),
                            {ok, U, NowNs};
                        {error, _} = Err ->
                            Err
                    end;
                not_found ->
                    {error, unauthenticated}
            end;
        _ ->
            validate_direct_ctx_map(CallerCtx, NowNs)
    end.

validate_direct_ctx_map(CallerCtx, NowNs) ->
    case maps:get(revoked, CallerCtx, false) of
        true ->
            {error, unauthenticated};
        false ->
            Exp = maps:get(expires_ns, CallerCtx, NowNs + 1000000000),
            case NowNs >= Exp of
                true ->
                    {error, unauthenticated};
                false ->
                    UserId = to_bin(maps:get(user_id, CallerCtx, <<>>)),
                    case lookup_user_rec(UserId) of
                        {ok, #user_rec{disabled = true}} ->
                            {error, unauthenticated};
                        {ok, #user_rec{login_keys = Keys} = U} ->
                            Fp = maps:get(login_key_fp, CallerCtx, <<0:256>>),
                            case ctx_key_fp_still_valid(Fp, Keys, CallerCtx, U#user_rec.user_id) of
                                true -> {ok, U, NowNs};
                                false -> {error, unauthenticated}
                            end;
                        not_found ->
                            {error, unauthenticated}
                    end
            end
    end.

has_scope_permission(#user_rec{brain_owner = IsBrainOwner}, _RepoOpt, brain) ->
    IsBrainOwner =:= true;
has_scope_permission(#user_rec{} = User, RepoOpt, root) ->
    Repo = case RepoOpt of
        undefined -> <<>>;
        R -> R
    end,
    case load_repo_owners_policy(Repo) of
        #{has_root_owners := true, root_owners := RootOwners} ->
            user_matches_owners(User#user_rec.user_id, RootOwners);
        _ ->
            %% §9.1: "A repository with no root OWNERS file is owned by the brain owners."
            User#user_rec.brain_owner =:= true
    end;
has_scope_permission(#user_rec{} = User, RepoOpt, {dir, DirPath0}) ->
    Repo = case RepoOpt of
        undefined -> <<>>;
        R -> R
    end,
    DirPath = trim_slashes(to_bin(DirPath0)),
    Policy = load_repo_owners_policy(Repo),
    case collect_dir_owners(DirPath, Policy) of
        none ->
            User#user_rec.brain_owner =:= true;
        {some, EffectiveOwners} ->
            user_matches_owners(User#user_rec.user_id, EffectiveOwners)
    end.

load_repo_owners_policy(Repo) ->
    case ets:whereis(?TAB_META) of
        undefined ->
            read_tip_owners_from_engine(Repo);
        _ ->
            case ets:lookup(?TAB_META, {repo_policy, Repo}) of
                [{_, TestPolicy}] ->
                    normalize_test_repo_policy(TestPolicy);
                [] ->
                    read_tip_owners_from_engine(Repo)
            end
    end.

normalize_test_repo_policy(Map) ->
    HasRoot = maps:is_key(root_owners, Map) orelse maps:is_key(<<"root_owners">>, Map),
    RootOwners = [to_bin(O) || O <- get_opt(Map, <<"root_owners">>, root_owners, [])],
    DefaultAuto = to_bin(get_opt(Map, <<"auto_approve_if">>, auto_approve_if, <<"none">>)),
    DefaultSelf = get_opt(Map, <<"self_approve">>, self_approve, true) =:= true,
    ProtPaths = [to_bin(P) || P <- get_opt(Map, <<"protected_paths">>, protected_paths, [])],
    HwFlag = (get_opt(Map, <<"hardware_key_for_owner_actions">>, hardware_key_for_owner_actions, false) =:= true)
        orelse (get_opt(Map, <<"require_hardware_key_for_owner_actions">>, require_hardware_key_for_owner_actions, false) =:= true),
    DirMap0 = get_opt(Map, <<"dir_owners">>, dir_owners, #{}),
    DirMap = maps:fold(
        fun(K, V, Acc) ->
            NormK = trim_slashes(to_bin(K)),
            Rule = case is_map(V) of
                true ->
                    R0 = #{
                        owners => [to_bin(O) || O <- get_opt(V, <<"owners">>, owners, [])],
                        inherit => get_opt(V, <<"inherit">>, inherit, true) =:= true
                    },
                    R1 = case get_opt(V, <<"auto_approve_if">>, auto_approve_if, undefined) of
                        undefined -> R0;
                        A -> R0#{auto_approve_if => to_bin(A)}
                    end,
                    case get_opt(V, <<"self_approve">>, self_approve, undefined) of
                        undefined -> R1;
                        S -> R1#{self_approve => (S =:= true)}
                    end;
                false when is_list(V) ->
                    #{owners => [to_bin(O) || O <- V], inherit => true}
            end,
            Acc#{NormK => Rule}
        end,
        #{},
        DirMap0
    ),
    FullDirMap = case HasRoot of
        true ->
            RootRule0 = maps:get(<<>>, DirMap, #{owners => RootOwners, inherit => true}),
            DirMap#{<<>> => RootRule0#{owners => RootOwners}};
        false ->
            DirMap
    end,
    #{
        has_root_owners => HasRoot,
        root_owners => RootOwners,
        dir_rules => FullDirMap,
        hardware_key_for_owner_actions => HwFlag,
        auto_approve_if => DefaultAuto,
        self_approve => DefaultSelf,
        protected_paths => ProtPaths
    }.

read_tip_owners_from_engine(<<>>) ->
    empty_repo_owners_policy();
read_tip_owners_from_engine(Repo) ->
    case resolve_live_engine_port() of
        undefined ->
            empty_repo_owners_policy();
        Port ->
            RootRule = engine_read_owners_toml(Port, Repo, <<"OWNERS">>),
            RepoCfg = engine_read_repo_config(Port, Repo),
            Base = #{
                hardware_key_for_owner_actions => maps:get(hardware_key_for_owner_actions, RepoCfg, false),
                auto_approve_if => maps:get(auto_approve_if, RepoCfg, <<"none">>),
                self_approve => maps:get(self_approve, RepoCfg, true),
                protected_paths => maps:get(protected_paths, RepoCfg, [])
            },
            case RootRule of
                {ok, #{owners := Owners} = R} ->
                    Base#{
                        has_root_owners => true,
                        root_owners => Owners,
                        dir_rules => #{<<>> => R, port_repo => {Port, Repo}}
                    };
                error ->
                    Base#{
                        has_root_owners => false,
                        root_owners => [],
                        dir_rules => #{port_repo => {Port, Repo}}
                    }
            end
    end.

empty_repo_owners_policy() ->
    #{
        has_root_owners => false,
        root_owners => [],
        dir_rules => #{},
        hardware_key_for_owner_actions => false,
        auto_approve_if => <<"none">>,
        self_approve => true,
        protected_paths => []
    }.

resolve_live_engine_port() ->
    Target = application:get_env(wot_core, engine_port, wot_engine_port),
    case Target of
        Pid when is_pid(Pid) ->
            case erlang:is_process_alive(Pid) of
                true -> Pid;
                false -> undefined
            end;
        Name when is_atom(Name) ->
            whereis(Name);
        _ ->
            whereis(wot_engine_port)
    end.

collect_dir_owners(DirPath, Policy) ->
    case collect_dir_rule_details(DirPath, Policy) of
        #{has_explicit := false} ->
            none;
        #{has_explicit := true, raw_owners := RawOwners} ->
            {some, lists:usort(RawOwners)}
    end.

collect_dir_rule_details(DirPath, #{dir_rules := DirRules} = Policy) ->
    Prefixes = ancestor_chain_bottom_up(DirPath),
    DefaultAuto = maps:get(auto_approve_if, Policy, <<"none">>),
    DefaultSelf = maps:get(self_approve, Policy, true),
    {RawOwners, AutoOpt, SelfOpt, FoundAny} =
        collect_chain_rule_details(Prefixes, DirRules, false, [], undefined, undefined),
    #{
        has_explicit => FoundAny,
        raw_owners => RawOwners,
        auto_approve_if => case AutoOpt of undefined -> DefaultAuto; A -> A end,
        self_approve => case SelfOpt of undefined -> DefaultSelf; S -> S end
    }.

collect_chain_rule_details([], _DirRules, FoundAny, Acc, AutoOpt, SelfOpt) ->
    {Acc, AutoOpt, SelfOpt, FoundAny};
collect_chain_rule_details([Dir | ParentDirs], DirRules, FoundAny, Acc, AutoOpt, SelfOpt) ->
    RuleOpt = case maps:find(Dir, DirRules) of
        {ok, R} when is_map(R) ->
            {ok, R};
        error ->
            case maps:find(port_repo, DirRules) of
                {ok, {Port, Repo}} ->
                    OwnersFile = case Dir of
                        <<>> -> <<"OWNERS">>;
                        _ -> <<Dir/binary, "/OWNERS">>
                    end,
                    engine_read_owners_toml(Port, Repo, OwnersFile);
                error ->
                    error
            end
    end,
    case RuleOpt of
        {ok, #{owners := Owners, inherit := Inherit} = Rule} ->
            Auto1 = case AutoOpt of
                undefined -> maps:get(auto_approve_if, Rule, undefined);
                _ -> AutoOpt
            end,
            Self1 = case SelfOpt of
                undefined -> maps:get(self_approve, Rule, undefined);
                _ -> SelfOpt
            end,
            NewAcc = Owners ++ Acc,
            case Inherit of
                true -> collect_chain_rule_details(ParentDirs, DirRules, true, NewAcc, Auto1, Self1);
                false -> {NewAcc, Auto1, Self1, true}
            end;
        error ->
            collect_chain_rule_details(ParentDirs, DirRules, FoundAny, Acc, AutoOpt, SelfOpt)
    end.

ancestor_chain_bottom_up(<<>>) ->
    [<<>>];
ancestor_chain_bottom_up(Dir) ->
    Segs = binary:split(Dir, <<"/">>, [global]),
    build_ancestors(Segs, []).

build_ancestors([], Acc) ->
    Acc ++ [<<>>];
build_ancestors(Segs, Acc) ->
    Cur = iolist_to_binary(lists:join(<<"/">>, Segs)),
    Init = lists:sublist(Segs, length(Segs) - 1),
    build_ancestors(Init, Acc ++ [Cur]).

engine_read_owners_toml(Port, Repo, Path) ->
    case engine_read_tip_file(Port, Repo, Path) of
        {ok, Bytes} when Bytes =/= <<>> ->
            case tomerl:parse(Bytes) of
                {ok, Map} when is_map(Map) ->
                    Owners = [to_bin(O) || O <- maps:get(<<"owners">>, Map, [])],
                    Inherit = maps:get(<<"inherit">>, Map, true) =:= true,
                    R0 = #{owners => Owners, inherit => Inherit},
                    R1 = case maps:find(<<"auto_approve_if">>, Map) of
                        {ok, A} -> R0#{auto_approve_if => to_bin(A)};
                        error -> R0
                    end,
                    R2 = case maps:find(<<"self_approve">>, Map) of
                        {ok, S} when is_boolean(S) -> R1#{self_approve => S};
                        _ -> R1
                    end,
                    {ok, R2};
                _ ->
                    error
            end;
        _ ->
            error
    end.

engine_read_repo_config(Port, Repo) ->
    case engine_read_tip_file(Port, Repo, <<".wot/config.toml">>) of
        {ok, Bytes} when Bytes =/= <<>> ->
            case tomerl:parse(Bytes) of
                {ok, Map} when is_map(Map) ->
                    Access = maps:get(<<"access">>, Map, #{}),
                    Ws = maps:get(<<"workspace">>, Map, #{}),
                    HwFlag = case maps:find(<<"hardware_key_for_owner_actions">>, Access) of
                        {ok, B} when is_boolean(B) -> B;
                        _ -> false
                    end,
                    AutoIf = to_bin(maps:get(<<"auto_approve_if">>, Access, <<"none">>)),
                    SelfApp = maps:get(<<"self_approve">>, Access, true) =:= true,
                    RawProt = maps:get(
                        <<"protected_paths">>,
                        Map,
                        maps:get(<<"protected_paths">>, Ws, maps:get(<<"protected_paths">>, Access, []))
                    ),
                    Prot = [to_bin(P) || P <- RawProt, is_binary(P) orelse is_list(P) orelse is_atom(P)],
                    #{
                        hardware_key_for_owner_actions => HwFlag,
                        auto_approve_if => AutoIf,
                        self_approve => SelfApp,
                        protected_paths => Prot
                    };
                _ ->
                    default_repo_config_map()
            end;
        _ ->
            default_repo_config_map()
    end.

default_repo_config_map() ->
    #{
        hardware_key_for_owner_actions => false,
        auto_approve_if => <<"none">>,
        self_approve => true,
        protected_paths => []
    }.

engine_read_tip_file(Port, Repo, Path) ->
    NowNs = erlang:system_time(nanosecond),
    BrainReaderCtx = #{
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
    },
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"read">>,
        <<"caller_principal">> => caller_principal_json(BrainReaderCtx),
        <<"args">> => #{<<"repo">> => Repo, <<"path">> => Path, <<"at">> => <<"main@tip">>}
    },
    case wot_port:call(Port, Req, <<>>, 5000) of
        {ok, #{<<"ok">> := true, <<"data">> := RespData}, FirstPayload, []}
          when is_binary(FirstPayload), byte_size(FirstPayload) > 0 ->
            IsBao = maps:get(<<"encoding">>, RespData, undefined) =:= <<"bao_v1">>,
            {ok, extract_bao_packet_data(RespData, FirstPayload, IsBao)};
        {ok, #{<<"ok">> := true, <<"data">> := RespData}, _FirstPayload, ExtraFrames} ->
            IsBao = maps:get(<<"encoding">>, RespData, undefined) =:= <<"bao_v1">>
                orelse maps:is_key(<<"root">>, RespData)
                orelse maps:is_key(<<"chunks">>, RespData),
            DataChunks = [extract_bao_packet_data(FrameHdr, P, IsBao) || {FrameHdr, P} <- ExtraFrames],
            {ok, iolist_to_binary(DataChunks)};
        _ ->
            error
    end.

extract_bao_packet_data(FrameHdr, Raw, DefaultBao) ->
    UseBao = case maps:get(<<"encoding">>, FrameHdr, undefined) of
        <<"bao_v1">> -> true;
        <<"raw">> -> false;
        _ -> DefaultBao
    end,
    case UseBao of
        true ->
            case Raw of
                <<Flag:8, _ChunkIdx:64/big, ProofLen:32/big, _Proof:ProofLen/binary, Data/binary>>
                  when Flag =:= 0 orelse Flag =:= 1 ->
                    Data;
                _ ->
                    Raw
            end;
        false ->
            Raw
    end.

user_matches_owners(UserId, OwnersList) ->
    Groups = get_acl_groups(),
    lists:any(
        fun
            (<<"*">>) ->
                true;
            (<<"group:", GroupName/binary>>) ->
                Members = [to_bin(M) || M <- maps:get(GroupName, Groups, [])],
                lists:member(UserId, Members);
            (OwnerEntry) ->
                to_bin(OwnerEntry) =:= UserId
        end,
        OwnersList
    ).

%% @doc Return merged custom protected-path globs for `Repo` from `.wot/config.toml`,
%% test `repo_policy` overrides, and live `acls_map` ETS (`repos.<repo>.protected_paths`).
-spec repo_protected_paths(binary() | string()) -> [binary()].
repo_protected_paths(<<>>) ->
    [];
repo_protected_paths("") ->
    [];
repo_protected_paths(Repo0) ->
    Repo = to_bin(Repo0),
    Policy = load_repo_owners_policy(Repo),
    FromPolicy = [to_bin(P) || P <- maps:get(protected_paths, Policy, [])],
    AclsMap = get_acls_map(),
    FromAcls = case maps:get(<<"repos">>, AclsMap, #{}) of
        #{Repo := RepoEntry} when is_map(RepoEntry) ->
            [to_bin(P) || P <- maps:get(<<"protected_paths">>, RepoEntry, [])];
        _ ->
            []
    end,
    lists:usort(FromPolicy ++ FromAcls).

%% @doc Check whether `Caller` is an active direct user session holding root `OWNERS`
%% (or `brain_owner` fallback when no root `OWNERS` exists, §9.1).
-spec is_root_owner(binary() | string(), term()) -> boolean().
is_root_owner(Repo0, Caller) ->
    case is_user_own_session(Caller) of
        false ->
            false;
        true ->
            case caller_user_id(Caller) of
                undefined ->
                    false;
                <<>> ->
                    false;
                Uid ->
                    Repo = to_bin(Repo0),
                    case load_repo_owners_policy(Repo) of
                        #{has_root_owners := true, root_owners := RootOwners} ->
                            user_matches_owners(Uid, RootOwners);
                        _ ->
                            is_brain_owner_caller(Uid, Caller)
                    end
            end
    end.

is_brain_owner_caller(Uid, Caller) ->
    case ets:whereis(?TAB_USERS) of
        undefined ->
            explicit_brain_owner_flag(Caller, true);
        _ ->
            case ets:lookup(?TAB_USERS, Uid) of
                [#user_rec{brain_owner = IsOwner, disabled = Disabled}] ->
                    (IsOwner =:= true) andalso (Disabled =/= true);
                [] ->
                    explicit_brain_owner_flag(Caller, false)
            end
    end.

explicit_brain_owner_flag(Caller, Default) when is_map(Caller) ->
    get_opt(Caller, <<"brain_owner">>, brain_owner, Default) =:= true;
explicit_brain_owner_flag(_, Default) ->
    Default.

active_brain_owner_ids(Caller) ->
    FromEts = case ets:whereis(?TAB_USERS) of
        undefined ->
            [];
        _ ->
            ets:foldl(
                fun
                    (#user_rec{user_id = Uid, brain_owner = true, disabled = false}, Acc) ->
                        [Uid | Acc];
                    (_, Acc) ->
                        Acc
                end,
                [],
                ?TAB_USERS
            )
    end,
    case {FromEts, caller_user_id(Caller)} of
        {[], Uid} when is_binary(Uid), Uid =/= <<>> ->
            case explicit_brain_owner_flag(Caller, false) of
                true -> [Uid];
                false -> []
            end;
        _ ->
            lists:usort(FromEts)
    end.

%% @doc Consolidated `OWNERS` + `.wot/config.toml` + live `acls_map` ETS evaluator
%% for `wot_change:check_owners/4` and `wot_land` / `wot_api_srv` landing gates.
-spec evaluate_change_owners(
    binary() | string(),
    [binary() | string()],
    map() | binary() | undefined,
    term()
) -> {ok, map()}.
evaluate_change_owners(Repo0, Paths, DiffRev, Caller) ->
    Repo = to_bin(Repo0),
    NormPaths = [trim_leading_slash(to_bin(P)) || P <- Paths],
    Policy = load_repo_owners_policy(Repo),
    CustomGlobs = repo_protected_paths(Repo),
    Groups = get_acl_groups(),
    BrainOwners = active_brain_owner_ids(Caller),
    {UserApprovers, AgentApproved, Blocked} = extract_change_approvals(DiffRev),
    ChecksPassed = extract_change_checks_passed(DiffRev),
    RevBy = extract_change_rev_by(DiffRev),
    ProtectedList = [P || P <- NormPaths, wot_change:is_protected_path(P, CustomGlobs)],
    Missing = lists:filtermap(
        fun(Path) ->
            Protected = wot_change:is_protected_path(Path, CustomGlobs),
            DirPath = path_parent_dir_for_owners(Path),
            Details = collect_dir_rule_details(DirPath, Policy),
            ReqOwners = case maps:get(has_explicit, Details, false) of
                false ->
                    BrainOwners;
                true ->
                    expand_acl_principals(maps:get(raw_owners, Details, []), Groups)
            end,
            AutoIf = maps:get(auto_approve_if, Details, <<"none">>),
            SelfApp = maps:get(self_approve, Details, true),
            OwnerOk = effective_change_owner_ok(ReqOwners, UserApprovers, SelfApp, RevBy),
            AutoOk = case {Protected, AutoIf} of
                {true, _} -> false;
                {false, <<"checks_pass">>} -> ChecksPassed;
                {false, <<"coordinator">>} -> AgentApproved;
                _ -> false
            end,
            SelfOk = can_caller_self_approve(Caller, RevBy, ReqOwners, SelfApp),
            case (OwnerOk orelse AutoOk orelse SelfOk) andalso (not Blocked) of
                true ->
                    false;
                false ->
                    {true, #{
                        <<"path">> => Path,
                        <<"required_owners">> => ReqOwners,
                        <<"protected">> => Protected,
                        <<"auto_approve_if">> => AutoIf
                    }}
            end
        end,
        NormPaths
    ),
    {ok, #{
        <<"satisfied">> => (Missing =:= []) andalso (not Blocked),
        <<"missing">> => Missing,
        <<"protected_paths">> => ProtectedList
    }}.

trim_leading_slash(<<"/", Rest/binary>>) -> trim_leading_slash(Rest);
trim_leading_slash(Bin) -> Bin.

path_parent_dir_for_owners(Path) ->
    case binary:split(Path, <<"/">>, [global]) of
        [] -> <<>>;
        [_File] -> <<>>;
        Parts -> trim_slashes(iolist_to_binary(lists:join(<<"/">>, lists:droplast(Parts))))
    end.

extract_change_approvals(DiffRev) when is_map(DiffRev) ->
    List = get_opt(DiffRev, <<"approvals">>, approvals, []),
    lists:foldl(
        fun
            (A, {Users, AgOk, Blk}) when is_map(A) ->
                Verdict = string:lowercase(to_bin(get_opt(A, <<"verdict">>, verdict, <<"approve">>))),
                ByP = to_bin(get_opt(A, <<"by_principal">>, by_principal, <<>>)),
                case Verdict of
                    <<"approve">> ->
                        case ByP of
                            <<"user:", User/binary>> ->
                                case binary:match(User, <<"<">>) of
                                    nomatch -> {[User | Users], AgOk, Blk};
                                    _ -> {Users, true, Blk}
                                end;
                            _ ->
                                {Users, true, Blk}
                        end;
                    V when V =:= <<"reject">>; V =:= <<"request_changes">>; V =:= <<"requestchanges">> ->
                        {Users, AgOk, true};
                    _ ->
                        {Users, AgOk, Blk}
                end;
            (_, Acc) ->
                Acc
        end,
        {[], false, false},
        List
    );
extract_change_approvals(_) ->
    {[], false, false}.

extract_change_checks_passed(DiffRev) when is_map(DiffRev) ->
    case get_opt(DiffRev, <<"checks_passed">>, checks_passed, undefined) of
        true -> true;
        false -> false;
        undefined ->
            Runs = get_opt(DiffRev, <<"checks">>, checks, []),
            (Runs =/= []) andalso lists:all(
                fun(R) when is_map(R) -> get_opt(R, <<"passed">>, passed, false) =:= true;
                   (_) -> false
                end,
                Runs
            )
    end;
extract_change_checks_passed(_) ->
    false.

extract_change_rev_by(DiffRev) when is_map(DiffRev) ->
    get_opt(DiffRev, <<"by">>, by, undefined);
extract_change_rev_by(_) ->
    undefined.

effective_change_owner_ok(ReqOwners, UserApprovers, SelfApp, RevBy) ->
    DirectAuthor = case SelfApp of
        false -> direct_rev_author_uid(RevBy);
        true -> undefined
    end,
    Eligible = case DirectAuthor of
        undefined -> UserApprovers;
        AuthorUid -> [U || U <- UserApprovers, U =/= AuthorUid]
    end,
    case ReqOwners of
        [] ->
            false;
        _ ->
            lists:any(
                fun
                    (<<"*">>) -> Eligible =/= [];
                    (O) -> lists:member(O, Eligible)
                end,
                ReqOwners
            )
    end.

direct_rev_author_uid(#{<<"user_id">> := Uid, <<"via">> := []}) ->
    to_bin(Uid);
direct_rev_author_uid(#{user_id := Uid, via := []}) ->
    to_bin(Uid);
direct_rev_author_uid(#{<<"user_id">> := Uid} = M) when not is_map_key(<<"via">>, M) ->
    to_bin(Uid);
direct_rev_author_uid(#{user_id := Uid} = M) when not is_map_key(via, M) ->
    to_bin(Uid);
direct_rev_author_uid(<<"user:", Rest/binary>>) ->
    case binary:match(Rest, <<"<">>) of
        nomatch -> Rest;
        _ -> undefined
    end;
direct_rev_author_uid(_) ->
    undefined.

can_caller_self_approve(Caller, RevBy, ReqOwners, SelfApproveEnabled) ->
    case SelfApproveEnabled andalso is_user_own_session(Caller) of
        false ->
            false;
        true ->
            CallerUid = caller_user_id(Caller),
            InOwners = case {CallerUid, ReqOwners} of
                {undefined, _} -> false;
                {_, []} -> false;
                _ -> lists:member(CallerUid, ReqOwners) orelse lists:member(<<"*">>, ReqOwners)
            end,
            RevDirectOk = case RevBy of
                undefined -> true;
                #{<<"user_id">> := Uid, <<"via">> := Via} ->
                    (to_bin(Uid) =:= CallerUid) andalso (Via =:= []);
                #{<<"user_id">> := Uid} ->
                    to_bin(Uid) =:= CallerUid;
                #{user_id := Uid, via := Via} ->
                    (to_bin(Uid) =:= CallerUid) andalso (Via =:= []);
                #{user_id := Uid} ->
                    to_bin(Uid) =:= CallerUid;
                Bin when is_binary(Bin) ->
                    Bin =:= <<"user:", CallerUid/binary>>;
                _ ->
                    false
            end,
            InOwners andalso RevDirectOk
    end.

hardware_policy_for(RepoOpt) ->
    DefaultReq = application:get_env(
        wot_core,
        hardware_key_for_owner_actions,
        application:get_env(wot_api, hardware_key_for_owner_actions, false)
    ) =:= true,
    DefaultFresh = application:get_env(
        wot_core,
        hardware_login_fresh_secs,
        application:get_env(wot_api, hardware_login_fresh_secs, ?DEFAULT_HW_FRESH_SECS)
    ),
    {BrainReq, FreshSecs} = case ets:whereis(?TAB_META) of
        undefined ->
            {DefaultReq, DefaultFresh};
        _ ->
            case ets:lookup(?TAB_META, hw_policy) of
                [{hw_policy, R, S}] -> {R, S};
                [] -> {DefaultReq, DefaultFresh}
            end
    end,
    RepoReq = case RepoOpt of
        undefined -> false;
        <<>> -> false;
        Repo ->
            Policy = load_repo_owners_policy(Repo),
            maps:get(hardware_key_for_owner_actions, Policy, false) =:= true
    end,
    {BrainReq orelse RepoReq, FreshSecs}.

check_hw_freshness(false, _FreshSecs, _CallerCtx, _NowNs) ->
    ok;
check_hw_freshness(true, FreshSecs, CallerCtx, NowNs) ->
    ReqDigest = maps:get(action_digest, CallerCtx, maps:get(<<"action_digest">>, CallerCtx, undefined)),
    case is_binary(ReqDigest) andalso ReqDigest =/= <<>> of
        true ->
            consume_stepup_for_caller(CallerCtx, ReqDigest, NowNs);
        false ->
            case session_hw_satisfies_policy(FreshSecs, CallerCtx, NowNs) of
                true ->
                    ok;
                false ->
                    consume_stepup_for_caller(CallerCtx, undefined, NowNs)
            end
    end.

session_hw_satisfies_policy(FreshSecs, CallerCtx, NowNs) ->
    HwFlags = maps:get(hw_flags, CallerCtx, maps:get(<<"hw_flags">>, CallerCtx, 0)),
    LoginNs = maps:get(login_ns, CallerCtx, maps:get(<<"login_ns">>, CallerCtx, 0)),
    MaxAgeNs = FreshSecs * 1000000000,
    IsFresh = NowNs >= LoginNs andalso (NowNs - LoginNs) =< MaxAgeNs,
    AuthMethod = maps:get(auth_method_u8, CallerCtx, maps:get(<<"auth_method_u8">>, CallerCtx, 0)),
    ChannelU8 = maps:get(channel_u8, CallerCtx, maps:get(<<"channel_u8">>, CallerCtx, 0)),
    FlagsOk = case AuthMethod =:= 1 orelse ChannelU8 =:= 1 of
        true ->
            NeedMask = ?SK_FLAG_UP bor ?SK_FLAG_UV,
            AllowSynced = allow_synced_passkeys_for_owner_actions(),
            ((HwFlags band NeedMask) =:= NeedMask)
                andalso (AllowSynced orelse ((HwFlags band ?WEBAUTHN_FLAG_BE) =:= 0))
                andalso webauthn_session_cred_be_ok(AuthMethod, CallerCtx, AllowSynced);
        false ->
            (HwFlags band ?SK_FLAG_UP) =/= 0
    end,
    FlagsOk andalso IsFresh.

webauthn_session_cred_be_ok(1, CallerCtx, false) ->
    UserId = to_bin(maps:get(user_id, CallerCtx, maps:get(<<"user_id">>, CallerCtx, <<>>))),
    Fp = maps:get(login_key_fp, CallerCtx, <<>>),
    case is_binary(Fp) andalso byte_size(Fp) =:= 32 andalso UserId =/= <<>> of
        false ->
            false;
        true ->
            PK = webauthn_primary_key(UserId, Fp),
            case engine_kv_get(<<"webauthn_creds">>, PK) of
                {ok, Bin} ->
                    case decode_webauthn_cred_cbor(Bin) of
                        {ok, #{revoked := false, backup_eligible := false}} -> true;
                        _ -> false
                    end;
                _ ->
                    false
            end
    end;
webauthn_session_cred_be_ok(_, _CallerCtx, _AllowSynced) ->
    true.

allow_synced_passkeys_for_owner_actions() ->
    application:get_env(wot_api, webauthn_allow_synced_passkeys_for_owner_actions, false) =:= true.

consume_stepup_for_caller(CallerCtx, ExpectedDigestOpt, NowNs) ->
    TokenSha = maps:get(token_sha256, CallerCtx, maps:get(<<"token_sha256">>, CallerCtx, undefined)),
    case is_binary(TokenSha) andalso byte_size(TokenSha) =:= 32 andalso ets:whereis(?TAB_STEPUPS) =/= undefined of
        false ->
            {error, hardware_key_required};
        true ->
            case ets:lookup(?TAB_STEPUPS, TokenSha) of
                [{TokenSha, #{
                    action_digest := StoredDigest,
                    hw_flags := HwFlags,
                    expires_ns := ExpNs
                }} = Entry] ->
                    case NowNs > ExpNs of
                        true ->
                            ets:delete_object(?TAB_STEPUPS, Entry),
                            {error, hardware_key_required};
                        false ->
                            NeedMask = ?SK_FLAG_UP bor ?SK_FLAG_UV,
                            AllowSynced = allow_synced_passkeys_for_owner_actions(),
                            FlagsOk = ((HwFlags band NeedMask) =:= NeedMask)
                                andalso (AllowSynced orelse ((HwFlags band ?WEBAUTHN_FLAG_BE) =:= 0)),
                            DigestOk = is_valid_stepup_digest(StoredDigest) andalso
                                ((ExpectedDigestOpt =:= undefined) orelse
                                 (byte_size(ExpectedDigestOpt) =:= byte_size(StoredDigest) andalso
                                  crypto:hash_equals(ExpectedDigestOpt, StoredDigest))),
                            case FlagsOk andalso DigestOk of
                                true ->
                                    ets:delete_object(?TAB_STEPUPS, Entry),
                                    ok;
                                false ->
                                    {error, hardware_key_required}
                            end
                    end;
                _ ->
                    {error, hardware_key_required}
            end
    end.

is_valid_stepup_digest(Digest) when is_binary(Digest), byte_size(Digest) > 7 ->
    binary:match(Digest, <<"sha256:">>) =:= {0, 7};
is_valid_stepup_digest(_) ->
    false.

gc_expired_stepups_now(NowNs) ->
    case ets:whereis(?TAB_STEPUPS) of
        undefined ->
            ok;
        Tab ->
            ets:foldl(
                fun
                    ({Key, #{expires_ns := ExpNs}}, Acc) when NowNs > ExpNs ->
                        ets:delete(Tab, Key),
                        Acc;
                    (_, Acc) ->
                        Acc
                end,
                ok,
                Tab
            )
    end.

maybe_audit_owner_action(CallerCtx, RepoOpt, Scope, ActionName) ->
    wot_audit:log_event(
        <<"owner_action">>,
        principal_string(CallerCtx),
        RepoOpt,
        #{
            <<"action">> => to_bin(ActionName),
            <<"scope">> => format_scope(Scope),
            <<"hw_flags">> => maps:get(hw_flags, CallerCtx, 0)
        }
    ).

maybe_audit_mutation(Kind, Principal, RepoOpt, Detail) ->
    wot_audit:log_event(Kind, Principal, RepoOpt, Detail).

format_scope(brain) -> <<"brain">>;
format_scope(root) -> <<"root">>;
format_scope({dir, P}) -> <<"dir:", (to_bin(P))/binary>>.

%%--------------------------------------------------------------------
%% `acls.toml` Longest-Prefix Evaluation (§9.1, §22.1)
%%--------------------------------------------------------------------

%% @doc Return the live `acls_map` from `wot_auth_meta` ETS without disk re-reads.
-spec get_acls_map() -> map().
get_acls_map() ->
    case ets:whereis(?TAB_META) of
        undefined ->
            case whereis(?MODULE) of
                Pid when is_pid(Pid) ->
                    case ets:whereis(?TAB_META) of
                        undefined -> #{};
                        _ -> lookup_acls_map_ets()
                    end;
                undefined ->
                    #{}
            end;
        _ ->
            lookup_acls_map_ets()
    end.

lookup_acls_map_ets() ->
    case ets:lookup(?TAB_META, acls_map) of
        [{acls_map, M}] when is_map(M) -> M;
        _ -> #{}
    end.

%% @doc Return live `[groups]` map from `wot_auth_meta` ETS `acls_map`.
-spec get_acl_groups() -> map().
get_acl_groups() ->
    case maps:get(<<"groups">>, get_acls_map(), #{}) of
        G when is_map(G) -> G;
        _ -> #{}
    end.

check_acl_access(Mode, Repo, UserId, Path0) ->
    Acls = get_acls_map(),
    ReposMap = maps:get(<<"repos">>, Acls, #{}),
    case maps:find(Repo, ReposMap) of
        error ->
            %% Access lists not enabled for this repository.
            true;
        {ok, RepoEntry} ->
            Rules = maps:get(<<"rules">>, RepoEntry, []),
            case Rules of
                [] ->
                    true;
                _ ->
                    Path = trim_slashes(Path0),
                    case longest_matching_rule(Rules, Path) of
                        none ->
                            %% §22.1: "when access lists are enabled, anything unlisted is denied."
                            false;
                        {ok, BestRule} ->
                            Field = case Mode of
                                read -> <<"read">>;
                                write -> <<"write">>
                            end,
                            Principals = maps:get(Field, BestRule, []),
                            user_matches_owners(UserId, Principals)
                    end
            end
    end.

longest_matching_rule(Rules, Path) ->
    Matches = lists:filtermap(
        fun(Rule) ->
            Prefix = trim_slashes(maps:get(<<"path_prefix">>, Rule, <<>>)),
            case acl_prefix_matches(Prefix, Path) of
                true -> {true, {byte_size(Prefix), Rule}};
                false -> false
            end
        end,
        Rules
    ),
    case Matches of
        [] ->
            none;
        _ ->
            [{_, Winner} | _] = lists:sort(fun({LenA, _}, {LenB, _}) -> LenA >= LenB end, Matches),
            {ok, Winner}
    end.

acl_prefix_matches(<<>>, _Path) ->
    true;
acl_prefix_matches(Prefix, Path) ->
    PSize = byte_size(Prefix),
    Path =:= Prefix orelse
        (byte_size(Path) > PSize andalso binary:part(Path, 0, PSize + 1) =:= <<Prefix/binary, "/">>).

ensure_valid_parent_grant(agent_session, Ctx) ->
    case maps:get(grant, Ctx, undefined) of
        G when is_map(G) -> {ok, (wot_grant:normalize(G))#{allow_owners_approval => false}};
        _ -> {error, grant_denied}
    end;
ensure_valid_parent_grant(_Kind, Ctx) ->
    {ok, effective_parent_grant(Ctx)}.

effective_parent_grant(#{principal_kind := user, via := [], grant := G}) ->
    wot_grant:normalize(G);
effective_parent_grant(#{grant := G}) ->
    (wot_grant:normalize(G))#{allow_owners_approval => false};
effective_parent_grant(_) ->
    wot_grant:full_user_grant().

resolve_parent_ctx(Token) when is_binary(Token); is_list(Token) ->
    authenticate_token(Token);
resolve_parent_ctx(Ctx) when is_map(Ctx) ->
    case maps:get(principal_kind, Ctx, undefined) of
        machine ->
            {ok, Ctx};
        _ ->
            case maps:get(token_sha256, Ctx, undefined) of
                Sha when is_binary(Sha), byte_size(Sha) =:= 32 ->
                    NowNs = erlang:system_time(nanosecond),
                    case lookup_session_by_hash(Sha) of
                        {ok, Rec} -> validate_session_chain(Rec, NowNs, []);
                        not_found -> {error, unauthenticated}
                    end;
                _ ->
                    NowNs = erlang:system_time(nanosecond),
                    case validate_direct_ctx_map(Ctx, NowNs) of
                        {ok, _, _} -> {ok, Ctx};
                        {error, _} = Err -> Err
                    end
            end
    end;
resolve_parent_ctx(_) ->
    {error, unauthenticated}.

%%--------------------------------------------------------------------
%% `wot-engine` Deterministic CBOR Persistence (`users`, `sessions`, `machines`)
%%--------------------------------------------------------------------

lookup_user_rec(<<>>) ->
    not_found;
lookup_user_rec(<<"@brain">>) ->
    not_found;
lookup_user_rec(UserId) ->
    case ets:whereis(?TAB_USERS) of
        undefined ->
            load_user_from_engine(UserId);
        _ ->
            case ets:lookup(?TAB_USERS, UserId) of
                [#user_rec{} = U] ->
                    {ok, U};
                [] ->
                    Self = whereis(?MODULE),
                    case self() =:= Self of
                        true ->
                            load_and_cache_user(UserId);
                        false ->
                            case Self of
                                Pid when is_pid(Pid) -> gen_server:call(Pid, {load_and_cache_user, UserId});
                                undefined -> load_user_from_engine(UserId)
                            end
                    end
            end
    end.

lookup_user_rec_local(UserId) ->
    case ets:lookup(?TAB_USERS, UserId) of
        [#user_rec{} = U] -> {ok, U};
        [] -> load_and_cache_user(UserId)
    end.

load_and_cache_user(UserId) ->
    case load_user_from_engine(UserId) of
        {ok, U} ->
            ets:insert(?TAB_USERS, U),
            {ok, U};
        not_found ->
            not_found
    end.

lookup_session_by_hash(TokenSha) ->
    case ets:lookup(?TAB_SESSIONS, TokenSha) of
        [#session_rec{} = S] ->
            {ok, S};
        [] ->
            Self = whereis(?MODULE),
            case self() =:= Self of
                true ->
                    load_and_cache_session(TokenSha);
                false ->
                    case Self of
                        Pid when is_pid(Pid) -> gen_server:call(Pid, {load_and_cache_session, TokenSha});
                        undefined -> load_session_from_engine(TokenSha)
                    end
            end
    end.

lookup_session_by_hash_local(TokenSha) ->
    case ets:lookup(?TAB_SESSIONS, TokenSha) of
        [#session_rec{} = S] -> {ok, S};
        [] -> load_and_cache_session(TokenSha)
    end.

load_and_cache_session(TokenSha) ->
    case load_session_from_engine(TokenSha) of
        {ok, S} ->
            ets:insert(?TAB_SESSIONS, S),
            {ok, S};
        not_found ->
            not_found
    end.

lookup_machine_rec(MachineId) ->
    case ets:lookup(?TAB_MACHINES, MachineId) of
        [#machine_rec{} = M] ->
            {ok, M};
        [] ->
            Self = whereis(?MODULE),
            case self() =:= Self of
                true ->
                    load_and_cache_machine(MachineId);
                false ->
                    case Self of
                        Pid when is_pid(Pid) -> gen_server:call(Pid, {load_and_cache_machine, MachineId});
                        undefined -> load_machine_from_engine(MachineId)
                    end
            end
    end.

lookup_machine_rec_local(MachineId) ->
    case ets:lookup(?TAB_MACHINES, MachineId) of
        [#machine_rec{} = M] -> {ok, M};
        [] -> load_and_cache_machine(MachineId)
    end.

load_and_cache_machine(MachineId) ->
    case load_machine_from_engine(MachineId) of
        {ok, M} ->
            ets:insert(?TAB_MACHINES, M),
            {ok, M};
        not_found ->
            not_found
    end.

persist_user_to_engine(#user_rec{} = U) ->
    Cbor = encode_user_cbor(U),
    kv_persist_put(<<"users">>, U#user_rec.user_id, Cbor).

persist_session_to_engine(#session_rec{} = S) ->
    Cbor = encode_session_cbor(S),
    case kv_persist_put(<<"sessions">>, S#session_rec.token_sha256, Cbor) of
        ok ->
            Meta0 = #{0 => S#session_rec.session_id},
            Meta = case S#session_rec.parent_sha256 of
                ParentSha when is_binary(ParentSha), byte_size(ParentSha) =:= 32 ->
                    Meta0#{1 => {bytes, ParentSha}};
                _ ->
                    Meta0
            end,
            kv_persist_put(
                <<"purge_epochs">>,
                <<0:8, "wot_auth_sess/", (S#session_rec.token_sha256)/binary>>,
                wot_cbor:encode(Meta)
            );
        {error, _} = Err ->
            Err
    end.

persist_machine_to_engine(#machine_rec{} = M) ->
    Cbor = encode_machine_cbor(M),
    kv_persist_put(<<"machines">>, M#machine_rec.machine_id, Cbor).

ra_active() ->
    case code:ensure_loaded(wot_ra_machine) of
        {module, wot_ra_machine} ->
            erlang:function_exported(wot_ra_machine, is_active, 0) andalso wot_ra_machine:is_active();
        _ ->
            false
    end.

kv_persist_put(Part, KeyBin, ValBin) ->
    RaRes = case ra_active() of
        true ->
            case wot_ra_machine:ra_global_put(Part, KeyBin, ValBin) of
                ok -> ok;
                {error, _} -> {error, storage_failed}
            end;
        false ->
            ok
    end,
    case RaRes of
        {error, _} = Err ->
            Err;
        ok ->
            case whereis(wot_engine_port) of
                undefined ->
                    ok;
                Port ->
                    case wot_ref:engine_kv_put(Port, Part, KeyBin, ValBin) of
                        ok -> ok;
                        {error, _} -> {error, storage_failed}
                    end
            end
    end.

kv_persist_delete(Part, KeyBin) ->
    RaRes = case ra_active() of
        true ->
            case wot_ra_machine:ra_global_delete(Part, KeyBin) of
                {ok, _} -> ok;
                {error, _} -> {error, storage_failed}
            end;
        false ->
            ok
    end,
    case RaRes of
        {error, _} = Err ->
            Err;
        ok ->
            case whereis(wot_engine_port) of
                undefined ->
                    ok;
                Port ->
                    case wot_ref:engine_kv_delete(Port, Part, KeyBin) of
                        ok -> ok;
                        {error, _} -> {error, storage_failed}
                    end
            end
    end.

hydrate_from_engine() ->
    case whereis(wot_engine_port) of
        undefined ->
            ok;
        Port ->
            NowNs = erlang:system_time(nanosecond),
            scan_partition_all(Port, <<"users">>, fun(Uid, ValBin) ->
                case decode_user_cbor(Uid, ValBin) of
                    {ok, U} -> ets:insert(?TAB_USERS, U);
                    not_found -> ok
                end
            end),
            scan_partition_all(Port, <<"machines">>, fun(Mid, ValBin) ->
                case decode_machine_cbor(Mid, ValBin) of
                    {ok, Mach} ->
                        ets:insert(?TAB_MACHINES, Mach),
                        maybe_register_wot_place(Mach);
                    not_found ->
                        ok
                end
            end),
            scan_partition_all(Port, <<"sessions">>, fun(Sha, ValBin) ->
                case decode_session_cbor(Sha, ValBin) of
                    {ok, #session_rec{expires_ns = Exp} = Sess} when NowNs < Exp ->
                        ets:insert(?TAB_SESSIONS, Sess);
                    _ ->
                        ok
                end
            end),
            case engine_kv_get(<<"purge_epochs">>, <<0:8, "wot_auth_acl_epoch">>) of
                {ok, EpochBin} ->
                    try wot_cbor:decode(EpochBin) of
                        Epoch when is_integer(Epoch) ->
                            ets:insert(?TAB_META, {acl_epoch, max(get_acl_epoch(), Epoch)});
                        _ ->
                            ok
                    catch
                        _:_ -> ok
                    end;
                not_found ->
                    ok
            end,
            ok
    end.

scan_partition_all(Port, Part, Fun) ->
    scan_partition_loop(Port, Part, undefined, Fun).

scan_partition_loop(Port, Part, Cursor, Fun) ->
    Opts = case Cursor of
        undefined -> #{limit => 512};
        _ -> #{limit => 512, cursor => Cursor}
    end,
    case wot_ref:engine_kv_scan(Port, Part, <<>>, Opts) of
        {ok, Entries, NextCursor} ->
            lists:foreach(
                fun({K, V}) -> _ = Fun(K, V) end,
                Entries
            ),
            case NextCursor of
                undefined -> ok;
                <<>> -> ok;
                _ -> scan_partition_loop(Port, Part, NextCursor, Fun)
            end;
        {error, _} ->
            ok
    end.

engine_kv_get(Part, KeyBin) ->
    case whereis(wot_engine_port) of
        undefined ->
            not_found;
        Port ->
            Req = #{
                <<"op">> => <<"kv_get">>,
                <<"part">> => Part,
                <<"key_b64">> => base64:encode(KeyBin)
            },
            case wot_port:call(Port, Req, <<>>, 5000) of
                {ok, #{<<"ok">> := true, <<"data">> := #{<<"found">> := true, <<"val_b64">> := ValB64}}, _, _}
                  when is_binary(ValB64) ->
                    {ok, base64:decode(ValB64)};
                _ ->
                    not_found
            end
    end.

%% Matches `UserRecord::encode` in `native/wot_vcs/src/traits.rs`:
%% `{0: display_name_tstr, 1: email_tstr, 2: login_keys [bstr], 3: brain_owner_bool, 4: disabled_bool}`
encode_user_cbor(#user_rec{} = U) ->
    wot_cbor:encode(#{
        0 => U#user_rec.display_name,
        1 => U#user_rec.email,
        2 => [{bytes, K} || K <- U#user_rec.login_keys],
        3 => U#user_rec.brain_owner,
        4 => U#user_rec.disabled
    }).

load_user_from_engine(UserId) ->
    case engine_kv_get(<<"users">>, UserId) of
        {ok, Bin} -> decode_user_cbor(UserId, Bin);
        not_found -> not_found
    end.

decode_user_cbor(UserId, Bin) ->
    try
        M = wot_cbor:decode(Bin),
        true = is_map(M),
        Name = maps:get(0, M),
        Email = maps:get(1, M),
        KeyItems = maps:get(2, M),
        BrainOwner = maps:get(3, M),
        Disabled = maps:get(4, M),
        true = is_binary(Name) andalso is_binary(Email) andalso is_list(KeyItems)
            andalso is_boolean(BrainOwner) andalso is_boolean(Disabled),
        Keys = [K || {bytes, K} <- lists:map(fun({bytes, _} = X) -> X end, KeyItems)],
        {ok, #user_rec{
            user_id = UserId,
            display_name = Name,
            email = Email,
            login_keys = Keys,
            brain_owner = BrainOwner,
            disabled = Disabled
        }}
    catch
        _:_ -> not_found
    end.

%% Matches `SessionRecord::encode` in `native/wot_vcs/src/traits.rs`:
%% `{0: principal_kind_u8, 1: user_id_tstr, 2?: via [{0: kind_u8, 1: id_tstr}],
%%   3?: grant_cbor_bstr, 4: expires_ns_i64, 5: revoked_bool,
%%   6: login_key_fp(32), 7: login_ns_i64, 8: hw_flags_u8,
%%   9?: auth_method_u8, 10?: channel_u8}`
encode_session_cbor(#session_rec{} = S) ->
    KindU8 = case S#session_rec.principal_kind of
        user -> 0;
        agent_session -> 1
    end,
    GrantBytes = wot_grant:encode_cbor(S#session_rec.grant),
    Base0 = #{
        0 => KindU8,
        1 => S#session_rec.user_id,
        3 => {bytes, GrantBytes},
        4 => S#session_rec.expires_ns,
        5 => S#session_rec.revoked,
        6 => {bytes, S#session_rec.login_key_fp},
        7 => S#session_rec.login_ns,
        8 => S#session_rec.hw_flags
    },
    Base1 = case S#session_rec.auth_method_u8 of
        0 -> Base0;
        AM -> Base0#{9 => AM}
    end,
    Base2 = case S#session_rec.channel_u8 of
        0 -> Base1;
        CH -> Base1#{10 => CH}
    end,
    Map = case S#session_rec.via of
        [] ->
            Base2;
        Via ->
            ViaCbor = [#{0 => via_kind_u8(K), 1 => to_bin(Id)} || {K, Id} <- Via],
            Base2#{2 => ViaCbor}
    end,
    wot_cbor:encode(Map).

load_session_from_engine(TokenSha) ->
    case engine_kv_get(<<"sessions">>, TokenSha) of
        {ok, Bin} -> decode_session_cbor(TokenSha, Bin);
        not_found -> not_found
    end.

decode_session_cbor(TokenSha, Bin) ->
    try
        M = wot_cbor:decode(Bin),
        true = is_map(M),
        Kind = case maps:get(0, M) of
            0 -> user;
            1 -> agent_session
        end,
        UserId = maps:get(1, M),
        true = is_binary(UserId),
        Via = case maps:find(2, M) of
            error -> [];
            {ok, VItems} when is_list(VItems) ->
                lists:map(
                    fun(VM) when is_map(VM) ->
                        VK = case maps:get(0, VM) of
                            0 -> user;
                            1 -> agent_session;
                            2 -> machine
                        end,
                        VId = maps:get(1, VM),
                        true = is_binary(VId),
                        {VK, VId}
                    end,
                    VItems
                )
        end,
        Grant = case maps:find(3, M) of
            error -> wot_grant:full_user_grant();
            {ok, {bytes, GB}} ->
                {ok, G} = wot_grant:decode_cbor(GB),
                G
        end,
        ExpNs = maps:get(4, M),
        Revoked = maps:get(5, M),
        {bytes, Fp} = maps:get(6, M),
        LoginNs = maps:get(7, M),
        HwFlags = maps:get(8, M),
        AuthMethod = maps:get(9, M, 0),
        Channel = maps:get(10, M, 0),
        true = is_integer(ExpNs) andalso is_boolean(Revoked)
            andalso is_integer(LoginNs) andalso is_integer(HwFlags)
            andalso is_integer(AuthMethod) andalso is_integer(Channel),
        {SessId, ParentSha} = load_session_chain_meta(TokenSha),
        {ok, #session_rec{
            token_sha256 = TokenSha,
            session_id = SessId,
            principal_kind = Kind,
            user_id = UserId,
            via = Via,
            grant = Grant,
            expires_ns = ExpNs,
            revoked = Revoked,
            login_key_fp = Fp,
            login_ns = LoginNs,
            hw_flags = HwFlags,
            parent_sha256 = ParentSha,
            auth_method_u8 = AuthMethod,
            channel_u8 = Channel
        }}
    catch
        _:_ -> not_found
    end.

load_session_chain_meta(TokenSha) ->
    DefaultId = hex_encode(binary:part(TokenSha, 0, 8)),
    case engine_kv_get(<<"purge_epochs">>, <<0:8, "wot_auth_sess/", TokenSha/binary>>) of
        {ok, Bin} ->
            try
                M = wot_cbor:decode(Bin),
                true = is_map(M),
                SessId = case maps:find(0, M) of
                    {ok, Id} when is_binary(Id) -> Id;
                    _ -> DefaultId
                end,
                ParentSha = case maps:find(1, M) of
                    {ok, {bytes, P}} when byte_size(P) =:= 32 -> P;
                    _ -> undefined
                end,
                {SessId, ParentSha}
            catch
                _:_ -> {DefaultId, undefined}
            end;
        not_found ->
            {DefaultId, undefined}
    end.

%% Matches `MachineRecord::encode` in `native/wot_vcs/src/traits.rs`:
%% `{0: device_pubkey(32), 1: capabilities [tstr], 2: paired_by_user_id_tstr, 3: paired_ns_i64, 4: revoked_bool}`
encode_machine_cbor(#machine_rec{} = M) ->
    wot_cbor:encode(#{
        0 => {bytes, M#machine_rec.device_pubkey},
        1 => [to_bin(C) || C <- M#machine_rec.capabilities],
        2 => M#machine_rec.paired_by_user_id,
        3 => M#machine_rec.paired_ns,
        4 => M#machine_rec.revoked
    }).

load_machine_from_engine(MachineId) ->
    case engine_kv_get(<<"machines">>, MachineId) of
        {ok, Bin} -> decode_machine_cbor(MachineId, Bin);
        not_found -> not_found
    end.

decode_machine_cbor(MachineId, Bin) ->
    try
        M = wot_cbor:decode(Bin),
        true = is_map(M),
        {bytes, Pub} = maps:get(0, M),
        CapItems = maps:get(1, M),
        PairedBy = maps:get(2, M),
        PairedNs = maps:get(3, M),
        Revoked = maps:get(4, M),
        true = is_list(CapItems) andalso is_binary(PairedBy)
            andalso is_integer(PairedNs) andalso is_boolean(Revoked),
        Caps = lists:map(fun(C) when is_binary(C) -> C end, CapItems),
        {ok, #machine_rec{
            machine_id = MachineId,
            device_pubkey = Pub,
            capabilities = Caps,
            paired_by_user_id = PairedBy,
            paired_ns = PairedNs,
            revoked = Revoked
        }}
    catch
        _:_ -> not_found
    end.

via_kind_u8(user) -> 0;
via_kind_u8(agent_session) -> 1;
via_kind_u8(machine) -> 2.

%%--------------------------------------------------------------------
%% Miscellaneous Internal Helpers
%%--------------------------------------------------------------------

-ifdef(TEST).
current_brain_spki() ->
    _ = code:ensure_loaded(wot_api_sup),
    case erlang:function_exported(wot_api_sup, brain_spki_sha256, 0) of
        true ->
            try wot_api_sup:brain_spki_sha256() of
                Raw when is_binary(Raw), byte_size(Raw) =:= 32 ->
                    {ok, {Raw, hex_encode(Raw)}};
                Hex when is_binary(Hex), byte_size(Hex) =:= 64 ->
                    case decode_hex32(Hex) of
                        {ok, Raw} -> {ok, {Raw, string:lowercase(Hex)}};
                        error -> {ok, fallback_spki()}
                    end;
                _ ->
                    {ok, fallback_spki()}
            catch
                _:_ -> {ok, fallback_spki()}
            end;
        false ->
            {ok, fallback_spki()}
    end.

fallback_spki() ->
    Raw = crypto:hash(sha256, <<"wotd-standalone-brain-spki">>),
    {Raw, hex_encode(Raw)}.
-else.
current_brain_spki() ->
    _ = code:ensure_loaded(wot_api_sup),
    case erlang:function_exported(wot_api_sup, brain_spki_sha256, 0) of
        true ->
            try wot_api_sup:brain_spki_sha256() of
                Raw when is_binary(Raw), byte_size(Raw) =:= 32 ->
                    {ok, {Raw, hex_encode(Raw)}};
                Hex when is_binary(Hex), byte_size(Hex) =:= 64 ->
                    case decode_hex32(Hex) of
                        {ok, Raw} -> {ok, {Raw, string:lowercase(Hex)}};
                        error -> {error, brain_spki_unavailable}
                    end;
                _ ->
                    {error, brain_spki_unavailable}
            catch
                _:_ -> {error, brain_spki_unavailable}
            end;
        false ->
            {error, brain_spki_unavailable}
    end.
-endif.

ensure_pg_started() ->
    case whereis(pg) of
        undefined ->
            case pg:start(pg) of
                {ok, _} -> ok;
                {error, {already_started, _}} -> ok;
                _ -> ok
            end;
        _ ->
            ok
    end.

broadcast_auth_invalidation(Kind, Info) ->
    Self = self(),
    try pg:get_members(wot_auth_events) of
        Members ->
            lists:foreach(
                fun(Pid) when Pid =/= Self ->
                    Pid ! {auth_invalidation, Kind, Info};
                   (_) ->
                    ok
                end,
                Members
            )
    catch
        _:_ -> ok
    end.

apply_auth_invalidation(session_revoked, #{<<"token_sha256">> := Sha}) ->
    ets:delete(?TAB_SESSIONS, Sha),
    ok;
apply_auth_invalidation(user_updated, #{<<"user_id">> := Uid}) ->
    ets:delete(?TAB_USERS, Uid),
    ToEvict = ets:foldl(
        fun(#session_rec{token_sha256 = Sha, user_id = U}, Acc) when U =:= Uid -> [Sha | Acc];
           (_, Acc) -> Acc
        end,
        [],
        ?TAB_SESSIONS
    ),
    lists:foreach(fun(Sha) -> ets:delete(?TAB_SESSIONS, Sha) end, ToEvict),
    ok;
apply_auth_invalidation(machine_updated, #{<<"machine_id">> := Mid}) ->
    ets:delete(?TAB_MACHINES, Mid),
    ok;
apply_auth_invalidation(acl_reloaded, #{<<"acl_epoch">> := Ep, <<"acls_map">> := AclsMap}) ->
    ets:insert(?TAB_META, {acls_map, AclsMap}),
    ets:insert(?TAB_META, {acl_epoch, max(get_acl_epoch(), Ep)}),
    ok;
apply_auth_invalidation(_, _) ->
    ok.

gc_expired_sessions_now(NowNs) ->
    prune_web_codes(NowNs),
    ExpiredShas = ets:foldl(
        fun(#session_rec{token_sha256 = Sha, expires_ns = Exp}, Acc) when NowNs >= Exp ->
            [Sha | Acc];
           (_, Acc) ->
            Acc
        end,
        [],
        ?TAB_SESSIONS
    ),
    lists:foreach(
        fun(Sha) ->
            ets:delete(?TAB_SESSIONS, Sha),
            _ = kv_persist_delete(<<"sessions">>, Sha),
            _ = kv_persist_delete(<<"purge_epochs">>, <<0:8, "wot_auth_sess/", Sha/binary>>)
        end,
        ExpiredShas
    ),
    ok.

check_challenge_rate_limit(UserId, PeerIp, NowNs, Buckets0) ->
    Cutoff = NowNs - ?CHALLENGE_WINDOW_NS,
    Buckets1 = maps:filter(
        fun(_K, TsList) ->
            lists:any(fun(T) -> T > Cutoff end, TsList)
        end,
        Buckets0
    ),
    Key = {UserId, PeerIp},
    Recent = [T || T <- maps:get(Key, Buckets1, []), T > Cutoff],
    case length(Recent) >= ?CHALLENGE_MAX_PER_WINDOW of
        true ->
            {rate_limited, Buckets1#{Key => Recent}};
        false ->
            {ok, Buckets1#{Key => [NowNs | Recent]}}
    end.

token_prefix_matches_channel(<<"wot_web_", _/binary>>, web) -> true;
token_prefix_matches_channel(_, web) -> false;
token_prefix_matches_channel(<<"wot_web_", _/binary>>, cli) -> false;
token_prefix_matches_channel(_, cli) -> true.

session_channel_matches(1, web) -> true;
session_channel_matches(_, web) -> false;
session_channel_matches(1, cli) -> false;
session_channel_matches(0, cli) -> true;
session_channel_matches(2, cli) -> true;
session_channel_matches(_, cli) -> false.

webauthn_cred_active(_UserId, Fp) when not is_binary(Fp); byte_size(Fp) =/= 32 ->
    false;
webauthn_cred_active(UserId, Fp) ->
    Key = <<(byte_size(UserId)):16/big, UserId/binary, Fp/binary>>,
    case engine_kv_get(<<"webauthn_creds">>, Key) of
        {ok, Bin} ->
            try wot_cbor:decode(Bin) of
                M when is_map(M) ->
                    maps:get(4, M, false) =/= true;
                _ ->
                    false
            catch
                _:_ -> false
            end;
        not_found ->
            false
    end.

compute_csrf_token(TokenSha) when is_binary(TokenSha), byte_size(TokenSha) =:= 32 ->
    hex_encode(crypto:mac(hmac, sha256, TokenSha, <<"csrf">>)).

revoke_session_by_sha(TokenSha) ->
    case lookup_session_by_hash_local(TokenSha) of
        {ok, Rec} ->
            Rec1 = Rec#session_rec{revoked = true},
            case persist_session_to_engine(Rec1) of
                ok ->
                    ets:insert(?TAB_SESSIONS, Rec1),
                    broadcast_auth_invalidation(session_revoked, #{
                        <<"token_sha256">> => TokenSha,
                        <<"user_id">> => Rec1#session_rec.user_id
                    }),
                    ok;
                {error, _} = Err ->
                    Err
            end;
        not_found ->
            ok
    end.

prune_web_codes(NowNs) ->
    Expired = ets:foldl(
        fun(#web_code_rec{code_sha256 = S, exp_ns = E}, Acc) when NowNs >= E -> [S | Acc];
           (_, Acc) -> Acc
        end,
        [],
        ?TAB_WEB_CODES
    ),
    lists:foreach(fun(S) -> ets:delete(?TAB_WEB_CODES, S) end, Expired),
    Size = ets:info(?TAB_WEB_CODES, size),
    case is_integer(Size) andalso Size >= ?MAX_WEB_CODES of
        true ->
            All = ets:tab2list(?TAB_WEB_CODES),
            Sorted = lists:sort(fun(A, B) -> A#web_code_rec.exp_ns =< B#web_code_rec.exp_ns end, All),
            ToDrop = Size - ?MAX_WEB_CODES + 1,
            lists:foreach(
                fun(C) -> ets:delete(?TAB_WEB_CODES, C#web_code_rec.code_sha256) end,
                lists:sublist(Sorted, ToDrop)
            );
        false ->
            ok
    end.

do_mint_web_login_code(CallerCtx, NowNs) ->
    UserId = maps:get(user_id, CallerCtx),
    prune_web_codes(NowNs),
    Code = <<"wcode_", (hex_encode(crypto:strong_rand_bytes(16)))/binary>>,
    CodeSha = crypto:hash(sha256, Code),
    ExpNs = NowNs + ?WEB_CODE_TTL_NS,
    Rec = #web_code_rec{
        code_sha256 = CodeSha,
        user_id = UserId,
        login_key_fp = maps:get(login_key_fp, CallerCtx, <<0:256>>),
        hw_flags = maps:get(hw_flags, CallerCtx, 0),
        login_ns = maps:get(login_ns, CallerCtx, NowNs),
        auth_method_u8 = maps:get(auth_method_u8, CallerCtx, 0),
        exp_ns = ExpNs
    },
    ets:insert(?TAB_WEB_CODES, Rec),
    {ok, #{<<"code">> => Code, <<"exp_ns">> => ExpNs}}.

do_redeem_web_login_code(<<>>) ->
    {error, unauthenticated};
do_redeem_web_login_code(CodeBin) ->
    NowNs = erlang:system_time(nanosecond),
    CodeSha = crypto:hash(sha256, CodeBin),
    case ets:take(?TAB_WEB_CODES, CodeSha) of
        [] ->
            {error, unauthenticated};
        [#web_code_rec{exp_ns = ExpNs}] when NowNs >= ExpNs ->
            {error, unauthenticated};
        [#web_code_rec{user_id = <<"@brain">>}] ->
            {error, unauthenticated};
        [#web_code_rec{user_id = UserId} = WCR] ->
            case lookup_user_rec_local(UserId) of
                not_found ->
                    {error, unauthenticated};
                {ok, #user_rec{disabled = true}} ->
                    {error, unauthenticated};
                {ok, #user_rec{login_keys = Keys} = User} ->
                    case ctx_key_fp_still_valid(
                        WCR#web_code_rec.login_key_fp,
                        Keys,
                        #{auth_method_u8 => WCR#web_code_rec.auth_method_u8},
                        UserId
                    ) of
                        false ->
                            {error, unauthenticated};
                        true ->
                            SessionId = <<"w_", (hex_encode(crypto:strong_rand_bytes(8)))/binary>>,
                            Token = <<"wot_web_", (hex_encode(crypto:strong_rand_bytes(32)))/binary>>,
                            TokenSha = crypto:hash(sha256, Token),
                            ExpNs = NowNs + ?DEFAULT_SESSION_TTL_NS,
                            Rec = #session_rec{
                                token_sha256 = TokenSha,
                                session_id = SessionId,
                                principal_kind = user,
                                user_id = UserId,
                                via = [],
                                grant = wot_grant:full_user_grant(),
                                expires_ns = ExpNs,
                                revoked = false,
                                login_key_fp = WCR#web_code_rec.login_key_fp,
                                login_ns = WCR#web_code_rec.login_ns,
                                hw_flags = WCR#web_code_rec.hw_flags,
                                parent_sha256 = undefined,
                                auth_method_u8 = WCR#web_code_rec.auth_method_u8,
                                channel_u8 = 1
                            },
                            case wot_audit:log_event(
                                <<"web_login_redeem">>,
                                <<"user:", UserId/binary>>,
                                undefined,
                                #{<<"hw_flags">> => WCR#web_code_rec.hw_flags, <<"session_id">> => SessionId}
                            ) of
                                {error, audit_failed} = Err ->
                                    Err;
                                ok ->
                                    evict_excess_web_sessions(UserId, NowNs),
                                    case persist_session_to_engine(Rec) of
                                        ok ->
                                            ets:insert(?TAB_SESSIONS, Rec),
                                            {ok, #{
                                                <<"session_token">> => Token,
                                                <<"expires_ns">> => ExpNs,
                                                <<"csrf_token">> => compute_csrf_token(TokenSha),
                                                <<"hw_flags">> => WCR#web_code_rec.hw_flags,
                                                <<"user">> => user_to_map(User)
                                            }};
                                        {error, _} = PersistErr ->
                                            PersistErr
                                    end
                            end
                    end
            end
    end.

evict_excess_web_sessions(UserId, NowNs) ->
    ActiveWeb = ets:foldl(
        fun(#session_rec{user_id = U, channel_u8 = 1, revoked = false, expires_ns = E} = S, Acc)
           when U =:= UserId, NowNs < E ->
                [S | Acc];
           (_, Acc) ->
                Acc
        end,
        [],
        ?TAB_SESSIONS
    ),
    case length(ActiveWeb) >= ?MAX_USER_WEB_SESSIONS of
        true ->
            Sorted = lists:sort(fun(A, B) -> A#session_rec.login_ns =< B#session_rec.login_ns end, ActiveWeb),
            DropCount = length(ActiveWeb) - ?MAX_USER_WEB_SESSIONS + 1,
            lists:foreach(
                fun(S) -> _ = revoke_session_by_sha(S#session_rec.token_sha256) end,
                lists:sublist(Sorted, DropCount)
            );
        false ->
            ok
    end.

do_revoke_all_user_sessions(UserId) ->
    ToRevoke = ets:foldl(
        fun(#session_rec{user_id = U, revoked = false} = S, Acc) when U =:= UserId ->
                [S#session_rec{revoked = true} | Acc];
           (_, Acc) ->
                Acc
        end,
        [],
        ?TAB_SESSIONS
    ),
    case revoke_session_batch(ToRevoke) of
        ok ->
            broadcast_auth_invalidation(user_updated, #{<<"user_id">> => UserId}),
            ok;
        {error, _} = Err ->
            Err
    end.

revoke_session_batch([]) ->
    ok;
revoke_session_batch([S | Rest]) ->
    case persist_session_to_engine(S) of
        ok ->
            ets:insert(?TAB_SESSIONS, S),
            revoke_session_batch(Rest);
        {error, _} = Err ->
            Err
    end.

extract_spki_pubkey(
    {'SubjectPublicKeyInfo', {'AlgorithmIdentifier', {1, 3, 101, 112}, Params}, PubField}
) when Params =:= asn1_NOVALUE orelse Params =:= <<>> ->
    case PubField of
        Pub when is_binary(Pub), byte_size(Pub) =:= 32 -> Pub;
        {0, Pub} when is_binary(Pub), byte_size(Pub) =:= 32 -> Pub;
        _ -> <<>>
    end;
extract_spki_pubkey(_) ->
    <<>>.

maybe_register_wot_place(#machine_rec{} = M) ->
    _ = code:ensure_loaded(wot_place),
    case erlang:function_exported(wot_place, register_machine, 1) of
        true ->
            try
                _ = wot_place:register_machine(#{
                    machine_id => M#machine_rec.machine_id,
                    <<"machine_id">> => M#machine_rec.machine_id,
                    device_pubkey => M#machine_rec.device_pubkey,
                    capabilities => M#machine_rec.capabilities,
                    <<"capabilities">> => M#machine_rec.capabilities,
                    revoked => M#machine_rec.revoked
                }),
                ok
            catch
                _:_ -> ok
            end;
        false ->
            ok
    end.

%% @doc Validate caller/auth context does not represent an agent session or token.
-spec check_no_agent_token(term()) -> ok | {error, user_session_required}.
check_no_agent_token(#{principal_kind := agent_session}) ->
    {error, user_session_required};
check_no_agent_token(#{source := tokens_file}) ->
    {error, user_session_required};
check_no_agent_token(#{via := Via}) when is_list(Via) ->
    case lists:any(
        fun
            ({agent_session, _}) -> true;
            (#{<<"kind">> := <<"AgentSession">>}) -> true;
            (_) -> false
        end,
        Via
    ) of
        true -> {error, user_session_required};
        false -> ok
    end;
check_no_agent_token(Token) when is_binary(Token); is_list(Token) ->
    case is_agent_token_like(Token) of
        true ->
            {error, user_session_required};
        false ->
            case authenticate_unix_token(Token) of
                {ok, Ctx} -> check_no_agent_token(Ctx);
                _ -> ok
            end
    end;
check_no_agent_token(_) ->
    ok.

is_agent_token_like(Val) ->
    Bin = to_bin_raw(Val),
    case Bin of
        <<"WOT_AGENT_TOKEN", _/binary>> -> true;
        <<"wot_agent_token:", _/binary>> -> true;
        <<"wot_agt_", _/binary>> -> true;
        <<"wot_tok_", _/binary>> -> true;
        _ -> false
    end.

caller_str(Token) when is_binary(Token); is_list(Token) ->
    case authenticate_token(Token) of
        {ok, Ctx} -> principal_string(Ctx);
        _ -> <<"unknown">>
    end;
caller_str(Ctx) when is_map(Ctx) ->
    principal_string(Ctx).

user_to_map(#user_rec{} = U) ->
    #{
        <<"user_id">> => U#user_rec.user_id,
        <<"display_name">> => U#user_rec.display_name,
        <<"email">> => U#user_rec.email,
        <<"brain_owner">> => U#user_rec.brain_owner,
        <<"disabled">> => U#user_rec.disabled,
        <<"login_key_fps">> => [hex_encode(crypto:hash(sha256, K)) || K <- U#user_rec.login_keys]
    }.

machine_to_map(#machine_rec{} = M) ->
    #{
        <<"machine_id">> => M#machine_rec.machine_id,
        <<"device_pubkey">> => hex_encode(M#machine_rec.device_pubkey),
        <<"capabilities">> => M#machine_rec.capabilities,
        <<"paired_by_user_id">> => M#machine_rec.paired_by_user_id,
        <<"paired_ns">> => M#machine_rec.paired_ns,
        <<"revoked">> => M#machine_rec.revoked
    }.

resolve_acls_path() ->
    case application:get_env(wot_api, acls_path) of
        {ok, P1} when P1 =/= undefined ->
            to_string(P1);
        _ ->
            case application:get_env(wot_core, acls_path) of
                {ok, P2} when P2 =/= undefined -> to_string(P2);
                _ -> "config/acls.toml"
            end
    end.

resolve_tokens_file_path() ->
    case application:get_env(wot_api, tokens_file) of
        {ok, P} when P =/= undefined ->
            to_string(P);
        _ ->
            Cfg = read_wotd_toml(),
            Server = maps:get(<<"server">>, Cfg, #{}),
            to_string(maps:get(<<"tokens_file">>, Server, <<"/var/lib/wotd/tokens">>))
    end.

read_wotd_toml() ->
    Path = case application:get_env(wot_api, config_path) of
        {ok, P1} when P1 =/= undefined ->
            to_string(P1);
        _ ->
            case application:get_env(wot_core, config_path) of
                {ok, P2} when P2 =/= undefined -> to_string(P2);
                _ -> "config/wotd.toml"
            end
    end,
    case tomerl:read_file(Path) of
        {ok, Map} when is_map(Map) -> Map;
        _ -> #{}
    end.

trim_slashes(<<>>) -> <<>>;
trim_slashes(<<"/", Rest/binary>>) -> trim_slashes(Rest);
trim_slashes(Bin) ->
    S = byte_size(Bin),
    case binary:at(Bin, S - 1) of
        $/ -> trim_slashes(binary:part(Bin, 0, S - 1));
        _ -> Bin
    end.

trim_ascii(<<C, Rest/binary>>) when C =:= $\s; C =:= $\t; C =:= $\n; C =:= $\r ->
    trim_ascii(Rest);
trim_ascii(Bin) ->
    trim_ascii_end(Bin).

trim_ascii_end(<<>>) ->
    <<>>;
trim_ascii_end(Bin) ->
    S = byte_size(Bin),
    case binary:at(Bin, S - 1) of
        C when C =:= $\s; C =:= $\t; C =:= $\n; C =:= $\r ->
            trim_ascii_end(binary:part(Bin, 0, S - 1));
        _ ->
            Bin
    end.

hex_encode(Bin) when is_binary(Bin) ->
    string:lowercase(binary:encode_hex(Bin)).

decode_hex32(HexBin) when is_binary(HexBin), byte_size(HexBin) =:= 64 ->
    decode_hex(HexBin);
decode_hex32(_) ->
    error.

decode_hex(HexBin) ->
    try binary:decode_hex(HexBin) of
        Raw -> {ok, Raw}
    catch
        _:_ -> error
    end.

get_opt(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, V} -> V;
        error -> maps:get(AtomKey, Map, Default)
    end.

maybe_bin(undefined) -> undefined;
maybe_bin(null) -> undefined;
maybe_bin(V) -> to_bin(V).

to_bin_raw(B) when is_binary(B) -> B;
to_bin_raw(L) when is_list(L) -> list_to_binary(L);
to_bin_raw(A) when is_atom(A) -> atom_to_binary(A, utf8).

to_bin(B) when is_binary(B) -> B;
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(I) when is_integer(I) -> integer_to_binary(I).

to_string(S) when is_list(S) -> S;
to_string(B) when is_binary(B) -> unicode:characters_to_list(B);
to_string(A) when is_atom(A) -> atom_to_list(A).

%%--------------------------------------------------------------------
%% WebAuthn FIDO2 Passkey Storage, Login Mint & Step-Up (§4.4, §6.4)
%%--------------------------------------------------------------------

with_active_user_ctx(TokenBin, Fun) when is_binary(TokenBin) ->
    case authenticate_token(TokenBin) of
        {ok, Ctx} -> with_active_user_ctx(Ctx, Fun);
        {error, _} = Err -> Err
    end;
with_active_user_ctx(CallerCtx, Fun) when is_map(CallerCtx) ->
    Kind = maps:get(principal_kind, CallerCtx, undefined),
    Via = maps:get(via, CallerCtx, []),
    Source = maps:get(source, CallerCtx, session),
    case Kind =:= user andalso Via =:= [] andalso Source =/= tokens_file of
        false ->
            {error, user_session_required};
        true ->
            case ensure_active_user_ctx(CallerCtx) of
                {error, _} = Err -> Err;
                {ok, _UserRec, _NowNs} -> Fun(CallerCtx)
            end
    end;
with_active_user_ctx(_, _) ->
    {error, unauthenticated}.

webauthn_primary_key(UserId, CredSha256) ->
    <<(byte_size(UserId)):16/big, UserId/binary, CredSha256:32/binary>>.

webauthn_reverse_key(CredSha256) ->
    <<16#F2, CredSha256:32/binary>>.

encode_webauthn_cred_cbor(M) ->
    Base0 = #{
        0 => {bytes, maps:get(cred_id, M)},
        1 => {bytes, maps:get(cose_pubkey, M)},
        2 => maps:get(sign_count, M, 0),
        3 => maps:get(backup_eligible, M, false) =:= true,
        4 => maps:get(revoked, M, false) =:= true,
        5 => to_bin(maps:get(label, M, <<"Passkey">>)),
        6 => maps:get(created_ns, M),
        10 => maps:get(backup_state, M, false) =:= true
    },
    Base1 = case maps:get(last_used_ns, M, undefined) of
        LU when is_integer(LU) -> Base0#{7 => LU};
        _ -> Base0
    end,
    Base2 = case maps:get(aaguid, M, undefined) of
        A when is_binary(A), byte_size(A) > 0 -> Base1#{8 => {bytes, A}};
        _ -> Base1
    end,
    Base3 = case maps:get(transports, M, []) of
        Ts when is_list(Ts), Ts =/= [] ->
            Base2#{9 => [to_bin(T) || T <- Ts]};
        _ ->
            Base2
    end,
    wot_cbor:encode(Base3).

decode_webauthn_cred_cbor(Bin) ->
    try
        M = wot_cbor:decode(Bin),
        true = is_map(M),
        {bytes, CredId} = maps:get(0, M),
        {bytes, CosePk} = maps:get(1, M),
        SignCount = maps:get(2, M),
        BackupEligible = maps:get(3, M),
        Revoked = maps:get(4, M),
        Label = maps:get(5, M),
        CreatedNs = maps:get(6, M),
        true = is_integer(SignCount) andalso SignCount >= 0
            andalso is_boolean(BackupEligible) andalso is_boolean(Revoked)
            andalso is_binary(Label) andalso is_integer(CreatedNs),
        LastUsedNs = case maps:get(7, M, undefined) of
            LU when is_integer(LU) -> LU;
            _ -> undefined
        end,
        Aaguid = case maps:get(8, M, undefined) of
            {bytes, A} -> A;
            _ -> undefined
        end,
        Transports = case maps:get(9, M, undefined) of
            Items when is_list(Items) -> lists:map(fun(T) when is_binary(T) -> T end, Items);
            _ -> []
        end,
        BackupState = case maps:get(10, M, false) of
            BS when is_boolean(BS) -> BS;
            _ -> false
        end,
        {ok, #{
            cred_id => CredId,
            cose_pubkey => CosePk,
            sign_count => SignCount,
            backup_eligible => BackupEligible,
            revoked => Revoked,
            label => Label,
            created_ns => CreatedNs,
            last_used_ns => LastUsedNs,
            aaguid => Aaguid,
            transports => Transports,
            backup_state => BackupState
        }}
    catch
        _:_ -> not_found
    end.

webauthn_cred_to_json(UserId, CredSha256, M) ->
    Base = #{
        <<"user_id">> => UserId,
        <<"cred_id_sha256">> => hex_encode(CredSha256),
        <<"cred_id_b64">> => base64:encode(maps:get(cred_id, M)),
        <<"cose_pubkey_b64">> => base64:encode(maps:get(cose_pubkey, M)),
        <<"sign_count">> => maps:get(sign_count, M),
        <<"backup_eligible">> => maps:get(backup_eligible, M),
        <<"backup_state">> => maps:get(backup_state, M, false),
        <<"revoked">> => maps:get(revoked, M),
        <<"label">> => maps:get(label, M),
        <<"created_ns">> => maps:get(created_ns, M),
        <<"transports">> => maps:get(transports, M, [])
    },
    case maps:get(last_used_ns, M, undefined) of
        undefined -> Base;
        LU -> Base#{<<"last_used_ns">> => LU}
    end.

do_webauthn_cred_put(CallerCtx, Args) ->
    UserId = maps:get(user_id, CallerCtx),
    CredHex = to_bin(maps:get(<<"cred_id_sha256">>, Args, <<>>)),
    CredB64 = to_bin(maps:get(<<"cred_id_b64">>, Args, <<>>)),
    CoseB64 = to_bin(maps:get(<<"cose_pubkey_b64">>, Args, <<>>)),
    Label = to_bin(maps:get(<<"label">>, Args, <<"Passkey">>)),
    BackupEligible = maps:get(<<"backup_eligible">>, Args, false) =:= true,
    BackupState = maps:get(<<"backup_state">>, Args, false) =:= true,
    SignCount = max(0, maps:get(<<"sign_count">>, Args, 0)),
    Transports = [to_bin(T) || T <- maps:get(<<"transports">>, Args, []), is_binary(T) orelse is_list(T)],
    case {decode_hex32(CredHex), decode_b64_safe(CredB64), decode_b64_safe(CoseB64)} of
        {{ok, CredSha}, {ok, CredId}, {ok, CosePk}} when byte_size(CredId) > 0, byte_size(CosePk) > 0 ->
            case crypto:hash_equals(crypto:hash(sha256, CredId), CredSha) of
                false ->
                    {error, path_invalid};
                true ->
                    Aaguid = case maps:get(<<"aaguid_b64">>, Args, undefined) of
                        AB when is_binary(AB), byte_size(AB) > 0 ->
                            case decode_b64_safe(AB) of
                                {ok, ABin} -> ABin;
                                error -> <<>>
                            end;
                        _ -> <<>>
                    end,
                    NowNs = erlang:system_time(nanosecond),
                    RecMap = #{
                        cred_id => CredId,
                        cose_pubkey => CosePk,
                        sign_count => SignCount,
                        backup_eligible => BackupEligible,
                        backup_state => BackupState,
                        revoked => false,
                        label => Label,
                        created_ns => NowNs,
                        aaguid => Aaguid,
                        transports => Transports
                    },
                    Cbor = encode_webauthn_cred_cbor(RecMap),
                    PK = webauthn_primary_key(UserId, CredSha),
                    RK = webauthn_reverse_key(CredSha),
                    case wot_audit:log_event(
                        <<"webauthn_cred_registered">>,
                        <<"user:", UserId/binary>>,
                        undefined,
                        #{<<"cred_id_sha256">> => hex_encode(CredSha), <<"backup_eligible">> => BackupEligible}
                    ) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            case kv_persist_put(<<"webauthn_creds">>, PK, Cbor) of
                                {error, _} = E1 -> E1;
                                ok ->
                                    case kv_persist_put(<<"webauthn_creds">>, RK, UserId) of
                                        {error, _} = E2 -> E2;
                                        ok -> {ok, webauthn_cred_to_json(UserId, CredSha, RecMap)}
                                    end
                            end
                    end
            end;
        _ ->
            {error, path_invalid}
    end.

lookup_webauthn_cred_by_sha_raw(CredSha) when byte_size(CredSha) =:= 32 ->
    case engine_kv_get(<<"webauthn_creds">>, webauthn_reverse_key(CredSha)) of
        {ok, UserId} when byte_size(UserId) > 0 ->
            PK = webauthn_primary_key(UserId, CredSha),
            case engine_kv_get(<<"webauthn_creds">>, PK) of
                {ok, Bin} ->
                    case decode_webauthn_cred_cbor(Bin) of
                        {ok, RecMap} -> {ok, UserId, PK, RecMap};
                        not_found -> not_found
                    end;
                not_found ->
                    not_found
            end;
        _ ->
            not_found
    end.

do_webauthn_cred_get(CredShaHex) ->
    case decode_hex32(CredShaHex) of
        error ->
            {error, path_invalid};
        {ok, CredSha} ->
            case lookup_webauthn_cred_by_sha_raw(CredSha) of
                {ok, UserId, _PK, RecMap} ->
                    {ok, webauthn_cred_to_json(UserId, CredSha, RecMap)};
                not_found ->
                    {error, not_found}
            end
    end.

do_webauthn_cred_list(CallerCtx) ->
    UserId = maps:get(user_id, CallerCtx),
    Prefix = <<(byte_size(UserId)):16/big, UserId/binary>>,
    Entries = case whereis(wot_engine_port) of
        undefined -> [];
        Port ->
            case wot_ref:engine_kv_scan(Port, <<"webauthn_creds">>, Prefix, #{limit => 256}) of
                {ok, Rows, _} -> Rows;
                _ -> []
            end
    end,
    Creds = lists:filtermap(
        fun({K, V}) ->
            PLen = byte_size(Prefix),
            case byte_size(K) =:= PLen + 32 of
                false -> false;
                true ->
                    <<_:PLen/binary, CredSha:32/binary>> = K,
                    case decode_webauthn_cred_cbor(V) of
                        {ok, RecMap} ->
                            Summary = maps:without(
                                [<<"cose_pubkey_b64">>, <<"cred_id_b64">>],
                                webauthn_cred_to_json(UserId, CredSha, RecMap)
                            ),
                            {true, Summary};
                        not_found ->
                            false
                    end
            end
        end,
        Entries
    ),
    {ok, #{<<"credentials">> => Creds}}.

do_webauthn_cred_revoke(CallerCtx, CredShaHex) ->
    UserId = maps:get(user_id, CallerCtx),
    case decode_hex32(CredShaHex) of
        error ->
            {error, path_invalid};
        {ok, CredSha} ->
            PK = webauthn_primary_key(UserId, CredSha),
            case engine_kv_get(<<"webauthn_creds">>, PK) of
                not_found ->
                    {error, not_found};
                {ok, Bin} ->
                    case decode_webauthn_cred_cbor(Bin) of
                        not_found ->
                            {error, not_found};
                        {ok, RecMap} ->
                            RecMap1 = RecMap#{revoked => true},
                            case wot_audit:log_event(
                                <<"webauthn_cred_revoked">>,
                                <<"user:", UserId/binary>>,
                                undefined,
                                #{<<"cred_id_sha256">> => hex_encode(CredSha)}
                            ) of
                                {error, audit_failed} = Err -> Err;
                                ok ->
                                    case kv_persist_put(<<"webauthn_creds">>, PK, encode_webauthn_cred_cbor(RecMap1)) of
                                        ok ->
                                            broadcast_auth_invalidation(user_updated, #{<<"user_id">> => UserId}),
                                            {ok, #{<<"revoked">> => true, <<"cred_id_sha256">> => hex_encode(CredSha)}};
                                        {error, _} = Err2 -> Err2
                                    end
                            end
                    end
            end
    end.

do_webauthn_cred_revoke_gateway(CredShaHex, ReasonBin) ->
    case decode_hex32(CredShaHex) of
        error ->
            {error, path_invalid};
        {ok, CredSha} ->
            case lookup_webauthn_cred_by_sha_raw(CredSha) of
                not_found ->
                    {error, not_found};
                {ok, UserId, PK, RecMap} ->
                    RecMap1 = RecMap#{revoked => true},
                    AuditKind = case ReasonBin of
                        <<"sign_count_rollback">> -> <<"webauthn_sign_count_rollback">>;
                        _ -> <<"webauthn_cred_revoked">>
                    end,
                    case wot_audit:log_event(
                        AuditKind,
                        <<"user:", UserId/binary>>,
                        undefined,
                        #{
                            <<"cred_id_sha256">> => hex_encode(CredSha),
                            <<"reason">> => ReasonBin,
                            <<"revoked">> => true
                        }
                    ) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            case kv_persist_put(<<"webauthn_creds">>, PK, encode_webauthn_cred_cbor(RecMap1)) of
                                ok ->
                                    broadcast_auth_invalidation(user_updated, #{<<"user_id">> => UserId}),
                                    {ok, #{<<"revoked">> => true, <<"cred_id_sha256">> => hex_encode(CredSha)}};
                                {error, _} = Err2 ->
                                    Err2
                            end
                    end
            end
    end.

do_webauthn_cred_update_sign_count(CredShaHex, NewCount, BackupState)
  when is_integer(NewCount), NewCount >= 0 ->
    case decode_hex32(CredShaHex) of
        error ->
            {error, path_invalid};
        {ok, CredSha} ->
            case lookup_webauthn_cred_by_sha_raw(CredSha) of
                not_found ->
                    {error, not_found};
                {ok, _UserId, _PK, #{revoked := true}} ->
                    {error, unauthenticated};
                {ok, UserId, PK, #{sign_count := OldCount} = RecMap} ->
                    case (OldCount > 0) andalso (NewCount =< OldCount) of
                        true ->
                            NowNs = erlang:system_time(nanosecond),
                            RecMapRevoked = RecMap#{
                                revoked => true,
                                last_used_ns => NowNs
                            },
                            _ = kv_persist_put(<<"webauthn_creds">>, PK, encode_webauthn_cred_cbor(RecMapRevoked)),
                            _ = wot_audit:log_event(
                                <<"webauthn_sign_count_rollback">>,
                                <<"user:", UserId/binary>>,
                                undefined,
                                #{
                                    <<"cred_id_sha256">> => hex_encode(CredSha),
                                    <<"stored_sign_count">> => OldCount,
                                    <<"presented_sign_count">> => NewCount,
                                    <<"revoked">> => true
                                }
                            ),
                            broadcast_auth_invalidation(user_updated, #{<<"user_id">> => UserId}),
                            {error, unauthenticated};
                        false ->
                            NowNs = erlang:system_time(nanosecond),
                            RecMap1 = RecMap#{
                                sign_count => NewCount,
                                last_used_ns => NowNs,
                                backup_state => BackupState
                            },
                            case kv_persist_put(<<"webauthn_creds">>, PK, encode_webauthn_cred_cbor(RecMap1)) of
                                ok -> {ok, #{<<"ok">> => true, <<"sign_count">> => NewCount}};
                                {error, _} = Err -> Err
                            end
                    end
            end
    end;
do_webauthn_cred_update_sign_count(_, _, _) ->
    {error, path_invalid}.

do_webauthn_session_mint(CredShaHex, HwFlags, NoteBin)
  when is_integer(HwFlags), HwFlags >= 0, HwFlags =< 255 ->
    case decode_hex32(CredShaHex) of
        error ->
            {error, unauthenticated};
        {ok, CredSha} ->
            case lookup_webauthn_cred_by_sha_raw(CredSha) of
                not_found ->
                    {error, unauthenticated};
                {ok, <<"@brain">>, _, _} ->
                    {error, unauthenticated};
                {ok, _UserId, _PK, #{revoked := true}} ->
                    {error, unauthenticated};
                {ok, UserId, _PK, _RecMap} ->
                    case lookup_user_rec_local(UserId) of
                        not_found ->
                            {error, unauthenticated};
                        {ok, #user_rec{disabled = true}} ->
                            {error, unauthenticated};
                        {ok, User} ->
                            NowNs = erlang:system_time(nanosecond),
                            SessionId = <<"w_", (hex_encode(crypto:strong_rand_bytes(8)))/binary>>,
                            Token = <<"wot_web_", (hex_encode(crypto:strong_rand_bytes(32)))/binary>>,
                            TokenSha = crypto:hash(sha256, Token),
                            ExpNs = NowNs + ?DEFAULT_SESSION_TTL_NS,
                            Rec = #session_rec{
                                token_sha256 = TokenSha,
                                session_id = SessionId,
                                principal_kind = user,
                                user_id = UserId,
                                via = [],
                                grant = wot_grant:full_user_grant(),
                                expires_ns = ExpNs,
                                revoked = false,
                                login_key_fp = CredSha,
                                login_ns = NowNs,
                                hw_flags = HwFlags,
                                parent_sha256 = undefined,
                                auth_method_u8 = 1,
                                channel_u8 = 1
                            },
                            case wot_audit:log_event(
                                <<"webauthn_login">>,
                                <<"user:", UserId/binary>>,
                                undefined,
                                #{
                                    <<"hw_flags">> => HwFlags,
                                    <<"session_id">> => SessionId,
                                    <<"note">> => NoteBin
                                }
                            ) of
                                {error, audit_failed} = Err ->
                                    Err;
                                ok ->
                                    evict_excess_web_sessions(UserId, NowNs),
                                    case persist_session_to_engine(Rec) of
                                        ok ->
                                            ets:insert(?TAB_SESSIONS, Rec),
                                            {ok, #{
                                                <<"session_token">> => Token,
                                                <<"expires_ns">> => ExpNs,
                                                <<"csrf_token">> => compute_csrf_token(TokenSha),
                                                <<"hw_flags">> => HwFlags,
                                                <<"user">> => user_to_map(User)
                                            }};
                                        {error, _} = PersistErr ->
                                            PersistErr
                                    end
                            end
                    end
            end
    end;
do_webauthn_session_mint(_, _, _) ->
    {error, path_invalid}.

do_webauthn_stepup_record(CallerCtx, HwFlags, ActionDigest)
  when is_integer(HwFlags), HwFlags >= 0, HwFlags =< 255 ->
    TokenSha = maps:get(token_sha256, CallerCtx, undefined),
    case lookup_session_by_hash_local(TokenSha) of
        not_found ->
            {error, unauthenticated};
        {ok, #session_rec{revoked = true}} ->
            {error, unauthenticated};
        {ok, #session_rec{user_id = UserId}} ->
            NeedMask = ?SK_FLAG_UP bor ?SK_FLAG_UV,
            AllowSynced = allow_synced_passkeys_for_owner_actions(),
            FlagsOk = ((HwFlags band NeedMask) =:= NeedMask)
                andalso (AllowSynced orelse ((HwFlags band ?WEBAUTHN_FLAG_BE) =:= 0)),
            case FlagsOk andalso is_valid_stepup_digest(ActionDigest) of
                false ->
                    {error, hardware_key_required};
                true ->
                    NowNs = erlang:system_time(nanosecond),
                    ExpNs = NowNs + ?STEPUP_TTL_NS,
                    case wot_audit:log_event(
                        <<"webauthn_stepup">>,
                        <<"user:", UserId/binary>>,
                        undefined,
                        #{<<"hw_flags">> => HwFlags, <<"action_digest">> => ActionDigest}
                    ) of
                        {error, audit_failed} = Err ->
                            Err;
                        ok ->
                            StepupEntry = #{
                                action_digest => ActionDigest,
                                hw_flags => HwFlags,
                                recorded_ns => NowNs,
                                expires_ns => ExpNs
                            },
                            ets:insert(?TAB_STEPUPS, {TokenSha, StepupEntry}),
                            {ok, #{
                                <<"ok">> => true,
                                <<"hw_flags">> => HwFlags,
                                <<"action_digest">> => ActionDigest,
                                <<"login_ns">> => NowNs,
                                <<"expires_ns">> => ExpNs
                            }}
                    end
            end
    end;
do_webauthn_stepup_record(_, _, _) ->
    {error, path_invalid}.

decode_b64_safe(Bin) when is_binary(Bin), byte_size(Bin) > 0 ->
    try base64:decode(Bin) of
        Raw -> {ok, Raw}
    catch
        _:_ -> error
    end;
decode_b64_safe(_) ->
    error.
