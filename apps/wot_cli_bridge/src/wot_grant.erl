%%%-------------------------------------------------------------------
%%% @doc Delegation grant parser, subset checker, clamping/attenuation,
%%% mandatory local sandbox `fs.deny` enforcement, protected-path
%%% write blocking, and RFC 8949 deterministic CBOR `grant_cbor` codec
%%% (§4.3, §9.1–9.2, §14.2, §15, §20.1, §22.2 item 5).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_grant).

-export([
    full_user_grant/0,
    mandatory_local_fs_deny/0,
    ensure_local_fs_deny/1,
    parse/1,
    split_token_grant/1,
    normalize/1,
    verify_subset/2,
    validate_and_clamp/2,
    attenuate/2,
    check_call/3,
    check_call/4,
    is_protected_path/1,
    is_protected_path/2,
    is_mutating_method/1,
    is_forbidden_agent_op/1,
    encode_cbor/1,
    decode_cbor/1,
    to_json_map/1
]).

-type repo_scope() :: all | [binary()].
-type cli_scope() :: all | [binary()].
-type profile() :: default | read_only.

-type grant() :: #{
    repos := repo_scope(),
    ro := [binary()],
    rw := [binary()],
    deny := [binary()],
    cli_allow := cli_scope(),
    profile := profile(),
    allow_owners_approval := boolean(),
    fs => #{deny := [binary()], ro => [binary()]}
}.

-export_type([grant/0, repo_scope/0, cli_scope/0, profile/0]).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

%% @doc Full baseline grant for a direct user session (still bounded by `acls.toml`).
-spec full_user_grant() -> grant().
full_user_grant() ->
    #{
        repos => all,
        ro => [<<>>],
        rw => [<<>>],
        deny => [],
        cli_allow => all,
        profile => default,
        allow_owners_approval => true,
        fs => #{deny => mandatory_local_fs_deny()}
    }.

%% @doc Mandatory local Tier-1 `fs.deny` entries (§14.2) so an agent running on
%% a user's machine can never read the user's Wot session, SSH login keys, or
%% local workstation daemon sockets / named pipes.
-spec mandatory_local_fs_deny() -> [binary()].
mandatory_local_fs_deny() ->
    [
        <<"~/.config/wot*">>,
        <<"~/.local/state/wot*">>,
        <<"~/.ssh">>,
        <<"ws_daemon.sock">>,
        <<"scm.sock">>,
        <<"%APPDATA%\\wot*">>,
        <<"%LOCALAPPDATA%\\wot*">>,
        <<"\\\\.\\pipe\\wot-*">>
    ].

%% @doc Ensure `mandatory_local_fs_deny/0` is appended to a grant map or path list.
-spec ensure_local_fs_deny(map() | [binary() | string()]) -> map() | [binary()].
ensure_local_fs_deny(List) when is_list(List) ->
    Existing = [to_bin(X) || X <- List],
    dedup_preserve(Existing ++ mandatory_local_fs_deny());
ensure_local_fs_deny(Map) when is_map(Map) ->
    Fs0 = get_opt(Map, <<"fs">>, fs, #{}),
    FsMap = case is_map(Fs0) of
        true -> Fs0;
        false -> #{}
    end,
    Deny0 = get_opt(FsMap, <<"deny">>, deny, []),
    Deny1 = ensure_local_fs_deny(to_list_safe(Deny0)),
    Fs1 = FsMap#{deny => Deny1},
    Map#{fs => Fs1}.

%% @doc Parse a grant from an Erlang map (`grant` map), raw CBOR
%% bytes (`grant_cbor`), or base64-encoded `grant_cbor`.
-spec parse(term()) -> {ok, grant()} | {error, term()}.
parse(Bin) when is_binary(Bin) ->
    case split_token_grant(Bin) of
        {ok, _ForUser, Grant} -> {ok, Grant};
        {error, _} = Err -> Err
    end;
parse(Map) when is_map(Map) ->
    try
        {ok, normalize_internal(Map, true)}
    catch
        throw:{grant_error, Reason} -> {error, Reason};
        _:_ -> {error, invalid_grant}
    end;
parse(_) ->
    {error, invalid_grant}.

%% @doc Parse either a raw grant binary/map or `"{for_user}:{grant_b64}"` produced
%% by `wot token create`. Returns `{ok, ForUserOrUndefined, Grant}` or `{error, invalid_grant}`.
-spec split_token_grant(term()) -> {ok, binary() | undefined, grant()} | {error, term()}.
split_token_grant(Map) when is_map(Map) ->
    case parse(Map) of
        {ok, G} -> {ok, undefined, G};
        Err -> Err
    end;
split_token_grant(Bin) when is_binary(Bin) ->
    case parse_binary_grant(Bin, true) of
        {ok, G, _Explicit} ->
            {ok, undefined, G};
        {error, _} ->
            case binary:split(Bin, <<":">>) of
                [ForUser, Payload] when ForUser =/= <<>>, Payload =/= <<>> ->
                    case is_valid_token_user(ForUser) of
                        true ->
                            case parse_binary_grant(Payload, true) of
                                {ok, G, _Explicit} -> {ok, ForUser, G};
                                {error, _} -> {error, invalid_grant}
                            end;
                        false ->
                            {error, invalid_grant}
                    end;
                _ ->
                    {error, invalid_grant}
            end
    end;
split_token_grant(_) ->
    {error, invalid_grant}.

parse_binary_grant(Bin, DefaultRootIfUnset) when is_binary(Bin) ->
    case decode_cbor_with_explicit(Bin) of
        {ok, Grant, Explicit} ->
            {ok, Grant, Explicit};
        {error, _} ->
            Trimmed = string:trim(Bin, both),
            case Trimmed of
                <<"{", _/binary>> ->
                    decode_json_grant(Trimmed, DefaultRootIfUnset);
                _ ->
                    try base64:decode(Trimmed) of
                        Raw ->
                            case decode_cbor_with_explicit(Raw) of
                                {ok, Grant, Explicit} ->
                                    {ok, Grant, Explicit};
                                {error, _} ->
                                    decode_json_grant(string:trim(Raw, both), DefaultRootIfUnset)
                            end
                    catch
                        _:_ -> {error, invalid_grant}
                    end
            end
    end.

decode_json_grant(<<"{", _/binary>> = JsonBin, DefaultRootIfUnset) ->
    try json:decode(JsonBin) of
        Map when is_map(Map) ->
            Vc = extract_vc_submap(Map),
            Explicit = explicit_keys_for_map(Vc, Map),
            {ok, normalize_internal(Map, DefaultRootIfUnset), Explicit};
        _ ->
            {error, invalid_grant}
    catch
        _:_ -> {error, invalid_grant}
    end;
decode_json_grant(_, _) ->
    {error, invalid_grant}.

is_valid_token_user(Bin) ->
    Bytes = binary_to_list(Bin),
    length(Bytes) =< 128 andalso lists:all(
        fun(C) ->
            (C >= $a andalso C =< $z) orelse
            (C >= $A andalso C =< $Z) orelse
            (C >= $0 andalso C =< $9) orelse
            C =:= $. orelse C =:= $_ orelse C =:= $- orelse C =:= $@
        end,
        Bytes
    ).

%% @doc Normalize a grant term into canonical `grant()` map form.
-spec normalize(term()) -> grant().
normalize(Grant) ->
    case parse(Grant) of
        {ok, G} -> G;
        {error, Reason} -> erlang:error({invalid_grant, Reason})
    end.

%% @doc Strictly check that `ChildTerm` does not widen `ParentTerm` in any
%% dimension (`repos`, `ro`, `rw`, `deny`, `cli_allow`, `profile`,
%% `allow_owners_approval`). Used by `session_delegate` (§22.2 item 5).
-spec verify_subset(term(), term()) -> ok | {error, grant_denied | invalid_grant}.
verify_subset(ParentTerm, ChildTerm) ->
    case {parse(ParentTerm), parse_preserving_explicit(ChildTerm)} of
        {{ok, Parent}, {ok, Child, ExplicitKeys}} ->
            verify_subset_maps(Parent, Child, ExplicitKeys);
        _ ->
            {error, invalid_grant}
    end.

%% @doc Validate both grants and clamp `ChildTerm` so its effective rights are
%% strictly bounded by `ParentTerm`, stripping `allow_owners_approval` and
%% appending `mandatory_local_fs_deny/0` to `fs.deny`.
-spec validate_and_clamp(term(), term()) -> {ok, grant()} | {error, term()}.
validate_and_clamp(ParentTerm, ChildTerm) ->
    case {parse(ParentTerm), parse(ChildTerm)} of
        {{ok, Parent}, {ok, Child}} ->
            {ok, clamp_grants(Parent, Child)};
        {{error, E}, _} ->
            {error, E};
        {_, {error, E}} ->
            {error, E}
    end.

%% @doc Attenuate `GrantTerm` by `{repo, R}`, `{subdir, P}`, `read_only`, or
%% another child grant map (§14.2, §22.2 item 6).
-spec attenuate(term(), {repo, binary() | string()} | {subdir, binary() | string()} | read_only | map()) ->
    grant().
attenuate(GrantTerm, {repo, Repo0}) ->
    G = normalize(GrantTerm),
    Repo = to_bin(Repo0),
    NewRepos = case maps:get(repos, G) of
        all ->
            [Repo];
        Allowed when is_list(Allowed) ->
            case lists:member(Repo, Allowed) of
                true -> [Repo];
                false -> []
            end
    end,
    G#{repos => NewRepos};
attenuate(GrantTerm, {subdir, Subdir0}) ->
    G = normalize(GrantTerm),
    Sub = norm_prefix(to_bin(Subdir0)),
    Ro1 = intersect_prefixes(maps:get(ro, G), [Sub]),
    Rw1 = case maps:get(profile, G) of
        read_only -> [];
        default -> intersect_prefixes(maps:get(rw, G), [Sub])
    end,
    G#{ro => Ro1, rw => Rw1};
attenuate(GrantTerm, read_only) ->
    G = normalize(GrantTerm),
    Ro1 = dedup_preserve(maps:get(ro, G) ++ maps:get(rw, G)),
    G#{
        profile => read_only,
        ro => Ro1,
        rw => [],
        allow_owners_approval => false
    };
attenuate(GrantTerm, ChildMap) when is_map(ChildMap) ->
    G = normalize(GrantTerm),
    Child = normalize(ChildMap),
    clamp_grants(G, Child).

%% @doc Enforce delegation grant on an agent session API/CLI call:
%% checks `cli_allow`, `read_only` profile, `repos`, `ro`/`rw` path prefixes,
%% `deny` prefixes, §4.3 path rules, and blocks writes to protected files
%% (`OWNERS`, `.wot/**`, and `protected_paths`).
-spec check_call(term(), atom() | binary() | string(), term()) ->
    ok | {error, grant_denied | path_invalid}.
check_call(GrantTerm, Method0, Target) ->
    {RepoOpt, Paths, ExtraProtected} = unpack_target(Method0, Target),
    ArgsMap = case is_map(Target) of true -> Target; false -> #{} end,
    check_call_impl(GrantTerm, RepoOpt, Method0, Paths, ExtraProtected, ArgsMap).

-spec check_call(term(), binary() | string() | undefined, atom() | binary() | string(), [binary() | string()]) ->
    ok | {error, grant_denied | path_invalid}.
check_call(GrantTerm, RepoOpt, Method0, Paths) ->
    check_call_impl(GrantTerm, RepoOpt, Method0, Paths, []).

%% @doc Check if a repository-relative path is protected (`OWNERS`, `.wot/**`,
%% or matching any glob in `ExtraProtected`).
-spec is_protected_path(binary() | string()) -> boolean().
is_protected_path(Path) ->
    is_protected_path(Path, []).

-spec is_protected_path(binary() | string(), [binary() | string()]) -> boolean().
is_protected_path(Path0, ExtraProtected) ->
    wot_change:is_protected_path(Path0, ExtraProtected).

%% @doc True if `Method` mutates repository, change, ref, user, machine, or cache state.
-spec is_mutating_method(atom() | binary() | string()) -> boolean().
is_mutating_method(Method0) ->
    M = normalize_method(Method0),
    case M of
        <<"read">> -> false;
        <<"list">> -> false;
        <<"ls">> -> false;
        <<"stat">> -> false;
        <<"diff">> -> false;
        <<"show">> -> false;
        <<"log">> -> false;
        <<"blame">> -> false;
        <<"merge_base">> -> false;
        <<"merge-base">> -> false;
        <<"resolve_prefix">> -> false;
        <<"search">> -> false;
        <<"findings">> -> false;
        <<"symbols">> -> false;
        <<"map">> -> false;
        <<"impact">> -> false;
        <<"comments">> -> false;
        <<"stream_blob">> -> false;
        <<"export_name_list">> -> false;
        <<"status">> -> false;
        <<"radar">> -> false;
        <<"sync_pull">> -> false;
        <<"check">> -> false;
        <<"build">> -> false;
        <<"auth_challenge">> -> false;
        <<"auth_verify">> -> false;
        <<"auth_me">> -> false;
        <<"machine_list">> -> false;
        <<"disk_stat">> -> false;
        <<"sccache_get">> -> false;
        <<"ws_usage">> -> false;
        <<"ws_snapshot">> -> false;
        <<"fetch_obj">> -> false;
        <<"get_obj_start">> -> false;
        <<"get_obj_chunk">> -> false;
        <<"get_obj_end">> -> false;
        <<"action_cache_lookup">> -> false;
        <<"git_export">> -> false;
        <<"verify">> -> false;
        <<"store_verify">> -> false;
        <<"thread_list">> -> false;
        <<"thread_get">> -> false;
        <<"attachment_info">> -> false;
        <<"attachment_s3_read_meta">> -> false;
        <<"attachment_s3_purge_outbox_list">> -> false;
        <<"attachment_s3_list_deks">> -> false;
        <<"symbols_ingest">> -> true;
        _ -> true
    end.

%% @doc Encode a grant into deterministic CBOR (`grant_cbor`) matching
%% `wot_vcs::traits::encode_grant_cbor`:
%% `{0?: repos [tstr], 1: ro [tstr], 2: rw [tstr], 3: deny [tstr], 4?: cli_allow [tstr], 5: allow_owners_approval}`.
-spec encode_cbor(term()) -> binary().
encode_cbor(GrantTerm) ->
    G = normalize(GrantTerm),
    Pairs0 = [
        {1, {array, [{text, P} || P <- lists:usort(maps:get(ro, G))]}},
        {2, {array, [{text, P} || P <- lists:usort(maps:get(rw, G))]}},
        {3, {array, [{text, P} || P <- lists:usort(maps:get(deny, G))]}},
        {5, {bool, maps:get(allow_owners_approval, G, false) =:= true}}
    ],
    Pairs1 = case maps:get(repos, G, all) of
        all -> Pairs0;
        Repos when is_list(Repos) ->
            [{0, {array, [{text, R} || R <- lists:usort(Repos)]}} | Pairs0]
    end,
    Pairs2 = case maps:get(cli_allow, G, all) of
        all -> Pairs1;
        Cli when is_list(Cli) ->
            Pairs1 ++ [{4, {array, [{text, C} || C <- lists:usort(Cli)]}}]
    end,
    cbor_encode_int_map(Pairs2).

%% @doc Decode `grant_cbor` deterministic CBOR bytes into a normalized `grant()`.
-spec decode_cbor(binary()) -> {ok, grant()} | {error, invalid_grant}.
decode_cbor(Bin) when is_binary(Bin) ->
    case decode_cbor_with_explicit(Bin) of
        {ok, Grant, _Explicit} -> {ok, Grant};
        {error, _} = Err -> Err
    end.

decode_cbor_with_explicit(Bin) when is_binary(Bin) ->
    try
        case cbor_decode_exact(Bin) of
            {map, Pairs} ->
                M = maps:from_list(Pairs),
                {Repos, Exp0} = case maps:find(0, M) of
                    error -> {all, []};
                    {ok, RVal} -> {decode_text_list(RVal), [repos]}
                end,
                Ro = decode_text_list(maps:get(1, M)),
                Rw = decode_text_list(maps:get(2, M)),
                Deny = decode_text_list(maps:get(3, M)),
                {CliAllow, Exp4} = case maps:find(4, M) of
                    error -> {all, []};
                    {ok, CVal} -> {decode_text_list(CVal), [cli_allow]}
                end,
                AllowOwners = case maps:get(5, M) of
                    {bool, B} -> B;
                    _ -> erlang:error(bad_bool)
                end,
                Profile = case {Rw, Ro} of
                    {[], [_ | _]} -> read_only;
                    _ -> default
                end,
                Grant = #{
                    repos => Repos,
                    ro => [norm_prefix(P) || P <- Ro],
                    rw => [norm_prefix(P) || P <- Rw],
                    deny => [norm_prefix(P) || P <- Deny],
                    cli_allow => CliAllow,
                    profile => Profile,
                    allow_owners_approval => AllowOwners,
                    fs => #{deny => mandatory_local_fs_deny()}
                },
                {ok, Grant, Exp0 ++ [ro, rw, deny] ++ Exp4 ++ [allow_owners_approval]};
            _ ->
                {error, invalid_grant}
        end
    catch
        _:_ -> {error, invalid_grant}
    end.

%% @doc Serialize a `grant()` to the exact JSON map shape expected by Rust `DelegationGrant`.
-spec to_json_map(term()) -> map().
to_json_map(GrantTerm) ->
    G = normalize(GrantTerm),
    ReposJson = case maps:get(repos, G, all) of
        all -> <<"All">>;
        List when is_list(List) -> #{<<"Allow">> => lists:usort(List)}
    end,
    Base = #{
        <<"repos">> => ReposJson,
        <<"ro_prefixes">> => lists:usort(maps:get(ro, G, [])),
        <<"rw_prefixes">> => lists:usort(maps:get(rw, G, [])),
        <<"deny_prefixes">> => lists:usort(maps:get(deny, G, [])),
        <<"allow_owners_approval">> => maps:get(allow_owners_approval, G, false) =:= true
    },
    case maps:get(cli_allow, G, all) of
        all -> Base;
        CliList when is_list(CliList) -> Base#{<<"cli_allow">> => lists:usort(CliList)}
    end.

%%--------------------------------------------------------------------
%% Internal Grant Normalization & Clamping
%%--------------------------------------------------------------------

parse_preserving_explicit(Bin) when is_binary(Bin) ->
    case parse_binary_grant(Bin, false) of
        {ok, G, Explicit} ->
            {ok, G, Explicit};
        {error, _} ->
            case split_token_grant(Bin) of
                {ok, _ForUser, Grant} ->
                    Explicit = explicit_from_grant_defaults(Grant),
                    {ok, Grant, Explicit};
                Err ->
                    Err
            end
    end;
parse_preserving_explicit(Map) when is_map(Map) ->
    try
        Vc = extract_vc_submap(Map),
        Explicit = explicit_keys_for_map(Vc, Map),
        {ok, normalize_internal(Map, false), Explicit}
    catch
        throw:{grant_error, Reason} -> {error, Reason};
        _:_ -> {error, invalid_grant}
    end;
parse_preserving_explicit(_) ->
    {error, invalid_grant}.

explicit_keys_for_map(Vc, Map) ->
    lists:filter(
        fun(Key) -> has_explicit_key(Vc, Map, Key) end,
        [repos, ro, rw, deny, cli_allow, profile, allow_owners_approval]
    ).

explicit_from_grant_defaults(G) ->
    [ro, rw, deny, allow_owners_approval] ++
    case maps:get(repos, G, all) of
        all -> [];
        _ -> [repos]
    end ++
    case maps:get(cli_allow, G, all) of
        all -> [];
        _ -> [cli_allow]
    end.

has_explicit_key(Vc, Top, repos) ->
    has_any_key(Vc, [repos, <<"repos">>]) orelse has_any_key(Top, [repos, <<"repos">>]);
has_explicit_key(Vc, _Top, ro) ->
    has_any_key(Vc, [ro, <<"ro">>, ro_prefixes, <<"ro_prefixes">>]);
has_explicit_key(Vc, _Top, rw) ->
    has_any_key(Vc, [rw, <<"rw">>, rw_prefixes, <<"rw_prefixes">>]);
has_explicit_key(Vc, _Top, deny) ->
    has_any_key(Vc, [deny, <<"deny">>, deny_prefixes, <<"deny_prefixes">>]);
has_explicit_key(Vc, Top, cli_allow) ->
    has_any_key(Vc, [cli_allow, <<"cli_allow">>, ops, <<"ops">>])
        orelse has_any_key(Top, [cli_allow, <<"cli_allow">>, ops, <<"ops">>]);
has_explicit_key(Vc, Top, profile) ->
    has_any_key(Vc, [profile, <<"profile">>]) orelse has_any_key(Top, [profile, <<"profile">>]);
has_explicit_key(Vc, Top, allow_owners_approval) ->
    has_any_key(Vc, [allow_owners_approval, <<"allow_owners_approval">>])
        orelse has_any_key(Top, [allow_owners_approval, <<"allow_owners_approval">>]).

has_any_key(Map, Keys) ->
    lists:any(fun(K) -> maps:is_key(K, Map) end, Keys).

extract_vc_submap(Map) ->
    case get_opt(Map, <<"vc">>, vc, undefined) of
        Sub when is_map(Sub) -> Sub;
        undefined -> Map;
        _ -> throw({grant_error, invalid_grant})
    end.

normalize_internal(Map, DefaultRootIfUnset) ->
    Vc = extract_vc_submap(Map),
    Profile0 = get_opt(Vc, <<"profile">>, profile, get_opt(Map, <<"profile">>, profile, default)),
    Profile = parse_profile(Profile0),

    Repos0 = get_opt(Vc, <<"repos">>, repos, get_opt(Map, <<"repos">>, repos, all)),
    Repos = parse_repo_scope(Repos0),

    HasRo = has_any_key(Vc, [ro, <<"ro">>, ro_prefixes, <<"ro_prefixes">>]),
    HasRw = has_any_key(Vc, [rw, <<"rw">>, rw_prefixes, <<"rw_prefixes">>]),

    RoRaw = get_first(Vc, [<<"ro">>, ro, <<"ro_prefixes">>, ro_prefixes],
        case DefaultRootIfUnset andalso not HasRo andalso not HasRw of
            true -> [<<>>];
            false -> []
        end),
    RwRaw = get_first(Vc, [<<"rw">>, rw, <<"rw_prefixes">>, rw_prefixes],
        case DefaultRootIfUnset andalso not HasRw andalso Profile =/= read_only of
            true ->
                case HasRo of
                    true -> [];
                    false -> [<<>>]
                end;
            false ->
                []
        end),
    DenyRaw = get_first(Vc, [<<"deny">>, deny, <<"deny_prefixes">>, deny_prefixes], []),

    %% Carry over fs.ro / fs.deny entries for protected paths + enforce mandatory local fs.deny (§14.2).
    Fs0 = get_opt(Map, <<"fs">>, fs, #{}),
    {FsRoCarry, FsDenyCarry, FsNorm} = normalize_fs(Fs0),

    RoList0 = [validate_prefix(P) || P <- parse_bin_list(RoRaw)] ++ FsRoCarry,
    RwList0 = [validate_prefix(P) || P <- parse_bin_list(RwRaw)],
    DenyList0 = [validate_prefix(P) || P <- parse_bin_list(DenyRaw)] ++ FsDenyCarry,

    {RoFinal, RwFinal} = case Profile of
        read_only ->
            {dedup_preserve(RoList0 ++ RwList0), []};
        default ->
            {dedup_preserve(RoList0), dedup_preserve(RwList0)}
    end,

    Cli0 = get_first(Vc, [<<"cli_allow">>, cli_allow, <<"ops">>, ops],
        get_first(Map, [<<"cli_allow">>, cli_allow, <<"ops">>, ops], all)),
    CliAllow = parse_cli_scope(Cli0),

    AllowOwners0 = get_opt(Vc, <<"allow_owners_approval">>, allow_owners_approval,
        get_opt(Map, <<"allow_owners_approval">>, allow_owners_approval, false)),
    AllowOwners = case Profile of
        read_only -> false;
        default -> AllowOwners0 =:= true
    end,

    #{
        repos => Repos,
        ro => RoFinal,
        rw => RwFinal,
        deny => dedup_preserve(DenyList0),
        cli_allow => CliAllow,
        profile => Profile,
        allow_owners_approval => AllowOwners,
        fs => FsNorm
    }.

normalize_fs(Fs0) when is_map(Fs0) ->
    HasRo = has_any_key(Fs0, [ro, <<"ro">>]),
    FsRo0 = parse_bin_list(get_opt(Fs0, <<"ro">>, ro, [])),
    FsDeny0 = parse_bin_list(get_opt(Fs0, <<"deny">>, deny, [])),
    CarryRo = [norm_prefix(P) || P <- FsRo0, is_repo_protected_carry(P)],
    CarryDeny = [norm_prefix(P) || P <- FsDeny0, is_repo_protected_carry(P)],
    Mandatory = mandatory_local_fs_deny(),
    FullFsDeny = dedup_preserve(FsDeny0 ++ Mandatory),
    FsNorm0 = #{deny => FullFsDeny},
    FsNorm = case HasRo of
        true ->
            NormRo = dedup_preserve([norm_fs_prefix(P) || P <- FsRo0]),
            FsNorm0#{ro => filter_fs_ro_not_denied(NormRo, FullFsDeny)};
        false ->
            FsNorm0
    end,
    {CarryRo, CarryDeny, FsNorm};
normalize_fs(_) ->
    {[], [], #{deny => mandatory_local_fs_deny()}}.

norm_fs_prefix(<<>>) -> <<>>;
norm_fs_prefix(<<"/">>) -> <<"/">>;
norm_fs_prefix(Bin) -> trim_trailing_slashes(Bin).

filter_fs_ro_not_denied(RoList, FsDeny) ->
    [P || P <- RoList, not lists:member(P, FsDeny)].

is_repo_protected_carry(P0) ->
    P = trim_leading_slashes(P0),
    case binary:match(P, [<<"~">>, <<"%">>, <<"\\">>]) of
        nomatch ->
            P =/= <<"ws_daemon.sock">> andalso P =/= <<"scm.sock">> andalso wot_change:is_protected_path(P);
        _ ->
            false
    end.

parse_profile(read_only) -> read_only;
parse_profile(<<"read_only">>) -> read_only;
parse_profile("read_only") -> read_only;
parse_profile(default) -> default;
parse_profile(<<"default">>) -> default;
parse_profile("default") -> default;
parse_profile(read_write) -> default;
parse_profile(<<"read_write">>) -> default;
parse_profile(undefined) -> default;
parse_profile(_) -> throw({grant_error, invalid_grant}).

parse_repo_scope(all) -> all;
parse_repo_scope(<<"All">>) -> all;
parse_repo_scope(<<"all">>) -> all;
parse_repo_scope(<<"*">>) -> all;
parse_repo_scope(#{<<"Allow">> := List}) -> parse_bin_list(List);
parse_repo_scope(#{allow := List}) -> parse_bin_list(List);
parse_repo_scope(List) when is_list(List) ->
    case io_lib:printable_unicode_list(List) andalso List =/= [] andalso is_integer(hd(List)) of
        true -> [to_bin(List)];
        false -> parse_bin_list(List)
    end;
parse_repo_scope(_) ->
    throw({grant_error, invalid_grant}).

parse_cli_scope(all) -> all;
parse_cli_scope(undefined) -> all;
parse_cli_scope(null) -> all;
parse_cli_scope(<<"all">>) -> all;
parse_cli_scope(<<"*">>) -> all;
parse_cli_scope(List) when is_list(List) ->
    dedup_preserve([normalize_method(X) || X <- parse_bin_list(List)]);
parse_cli_scope(_) ->
    throw({grant_error, invalid_grant}).

parse_bin_list(List) when is_list(List) ->
    case is_char_string(List) of
        true -> [unicode:characters_to_binary(List)];
        false -> [to_bin_checked(X) || X <- List]
    end;
parse_bin_list(Bin) when is_binary(Bin) ->
    [Bin];
parse_bin_list(_) ->
    throw({grant_error, invalid_grant}).

is_char_string([]) ->
    false;
is_char_string(L) ->
    lists:all(fun(C) -> is_integer(C) andalso C >= 0 andalso C =< 16#10FFFF end, L).

to_bin_checked(B) when is_binary(B) -> B;
to_bin_checked(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin_checked(L) when is_list(L) ->
    case unicode:characters_to_binary(L) of
        Bin when is_binary(Bin) -> Bin;
        _ -> throw({grant_error, invalid_grant})
    end;
to_bin_checked(_) ->
    throw({grant_error, invalid_grant}).

validate_prefix(P0) ->
    P = norm_prefix(P0),
    case binary:match(P, <<0>>) of
        {_, _} -> throw({grant_error, path_invalid});
        nomatch -> ok
    end,
    case P of
        <<>> ->
            <<>>;
        _ ->
            Segs = binary:split(P, <<"/">>, [global]),
            case lists:any(fun(S) -> S =:= <<>> orelse S =:= <<".">> orelse S =:= <<"..">> end, Segs) of
                true -> throw({grant_error, path_invalid});
                false -> P
            end
    end.

clamp_grants(Parent, Child) ->
    Repos = intersect_scope(maps:get(repos, Parent), maps:get(repos, Child)),
    Profile = case {maps:get(profile, Parent), maps:get(profile, Child)} of
        {read_only, _} -> read_only;
        {_, read_only} -> read_only;
        _ -> default
    end,
    Deny = dedup_preserve(maps:get(deny, Parent) ++ maps:get(deny, Child)),
    ParentRead = dedup_preserve(maps:get(ro, Parent) ++ maps:get(rw, Parent)),
    ChildRead = dedup_preserve(maps:get(ro, Child) ++ maps:get(rw, Child)),
    Ro = intersect_prefixes(ParentRead, ChildRead),
    Rw = case Profile of
        read_only -> [];
        default -> intersect_prefixes(maps:get(rw, Parent), maps:get(rw, Child))
    end,
    CliAllow = intersect_scope(maps:get(cli_allow, Parent), maps:get(cli_allow, Child)),
    ParentFs = maps:get(fs, Parent, #{}),
    ChildFs = maps:get(fs, Child, #{}),
    FsDeny = dedup_preserve(
        maps:get(deny, ParentFs, []) ++
        maps:get(deny, ChildFs, []) ++
        mandatory_local_fs_deny()
    ),
    FsOut0 = #{deny => FsDeny},
    FsOut = case {maps:find(ro, ParentFs), maps:find(ro, ChildFs)} of
        {error, error} ->
            FsOut0;
        {error, {ok, CRo}} ->
            FsOut0#{ro => filter_fs_ro_not_denied(CRo, FsDeny)};
        {{ok, PRo}, error} ->
            FsOut0#{ro => filter_fs_ro_not_denied(PRo, FsDeny)};
        {{ok, PRo}, {ok, CRo}} ->
            FsOut0#{ro => filter_fs_ro_not_denied(intersect_fs_prefixes(PRo, CRo), FsDeny)}
    end,
    #{
        repos => Repos,
        ro => Ro,
        rw => Rw,
        deny => Deny,
        cli_allow => CliAllow,
        profile => Profile,
        allow_owners_approval => false,
        fs => FsOut
    }.

intersect_fs_prefixes(ListA, ListB) ->
    Pairs = [
        case fs_prefix_contains(A, B) of
            true -> {true, B};
            false ->
                case fs_prefix_contains(B, A) of
                    true -> {true, A};
                    false -> false
                end
        end
        || A <- ListA, B <- ListB
    ],
    dedup_preserve([P || {true, P} <- Pairs]).

fs_prefix_contains(Parent0, Candidate0) ->
    P = norm_fs_prefix(Parent0),
    C = norm_fs_prefix(Candidate0),
    case P of
        <<>> ->
            true;
        <<"/">> ->
            binary:first(C) =:= $/;
        _ ->
            PSize = byte_size(P),
            C =:= P orelse
                (byte_size(C) > PSize andalso
                 binary:part(C, 0, PSize + 1) =:= <<P/binary, "/">>)
    end.

intersect_scope(all, Right) -> Right;
intersect_scope(Left, all) -> Left;
intersect_scope(Left, Right) when is_list(Left), is_list(Right) ->
    dedup_preserve([X || X <- Right, lists:member(X, Left)]).

verify_subset_maps(Parent, Child, ExplicitKeys) ->
    Checks = [
        fun() -> check_repo_subset(maps:get(repos, Parent), maps:get(repos, Child)) end,
        fun() -> check_profile_subset(maps:get(profile, Parent), maps:get(profile, Child)) end,
        fun() -> check_rw_subset(Parent, Child) end,
        fun() -> check_ro_subset(Parent, Child) end,
        fun() -> check_deny_subset(Parent, Child, ExplicitKeys) end,
        fun() -> check_cli_subset(maps:get(cli_allow, Parent), maps:get(cli_allow, Child), ExplicitKeys) end,
        fun() -> check_owners_subset(maps:get(allow_owners_approval, Parent), maps:get(allow_owners_approval, Child)) end,
        fun() -> check_fs_subset(Parent, Child) end
    ],
    run_checks(Checks).

run_checks([]) ->
    ok;
run_checks([F | Rest]) ->
    case F() of
        ok -> run_checks(Rest);
        Err -> Err
    end.

check_repo_subset(all, _) ->
    ok;
check_repo_subset(ParentList, all) when is_list(ParentList) ->
    {error, grant_denied};
check_repo_subset(ParentList, ChildList) when is_list(ParentList), is_list(ChildList) ->
    case lists:all(fun(R) -> lists:member(R, ParentList) end, ChildList) of
        true -> ok;
        false -> {error, grant_denied}
    end.

check_profile_subset(read_only, default) ->
    %% Allowed only if child rw is empty; check_rw_subset also verifies rw = [].
    ok;
check_profile_subset(_, _) ->
    ok.

check_rw_subset(Parent, Child) ->
    ParentRw = maps:get(rw, Parent),
    ParentDeny = maps:get(deny, Parent),
    ChildRw = maps:get(rw, Child),
    AllCovered = lists:all(
        fun(C) ->
            prefixes_cover(ParentRw, C) andalso not prefixes_cover(ParentDeny, C)
        end,
        ChildRw
    ),
    case AllCovered of
        true -> ok;
        false -> {error, grant_denied}
    end.

check_ro_subset(Parent, Child) ->
    ParentRead = maps:get(ro, Parent) ++ maps:get(rw, Parent),
    ParentDeny = maps:get(deny, Parent),
    ChildRo = maps:get(ro, Child),
    AllCovered = lists:all(
        fun(C) ->
            prefixes_cover(ParentRead, C) andalso not prefixes_cover(ParentDeny, C)
        end,
        ChildRo
    ),
    case AllCovered of
        true -> ok;
        false -> {error, grant_denied}
    end.

check_deny_subset(Parent, Child, ExplicitKeys) ->
    ParentDeny = maps:get(deny, Parent),
    case ParentDeny of
        [] ->
            ok;
        _ ->
            case lists:member(deny, ExplicitKeys) of
                false ->
                    %% Child explicitly omitted `deny` or dropped parent denials
                    {error, grant_denied};
                true ->
                    ChildDeny = maps:get(deny, Child),
                    case lists:all(fun(PD) -> prefixes_cover(ChildDeny, PD) end, ParentDeny) of
                        true -> ok;
                        false -> {error, grant_denied}
                    end
            end
    end.

check_cli_subset(all, _, _) ->
    ok;
check_cli_subset(ParentCli, all, ExplicitKeys) when is_list(ParentCli) ->
    case lists:member(cli_allow, ExplicitKeys) of
        true -> {error, grant_denied};
        false -> ok
    end;
check_cli_subset(ParentCli, ChildCli, _ExplicitKeys) when is_list(ParentCli), is_list(ChildCli) ->
    case lists:all(fun(C) -> lists:member(C, ParentCli) end, ChildCli) of
        true -> ok;
        false -> {error, grant_denied}
    end.

check_owners_subset(false, true) ->
    {error, grant_denied};
check_owners_subset(_, _) ->
    ok.

check_fs_subset(Parent, Child) ->
    ParentFs = maps:get(fs, Parent, #{}),
    ChildFs = maps:get(fs, Child, #{}),
    PFSDeny = maps:get(deny, ParentFs, []),
    CFSDeny = maps:get(deny, ChildFs, []),
    DenyOk = lists:all(
        fun(D) -> lists:any(fun(CD) -> fs_prefix_contains(CD, D) end, CFSDeny) end,
        PFSDeny
    ),
    RoOk = case maps:find(ro, ParentFs) of
        error ->
            true;
        {ok, PRo} ->
            case maps:find(ro, ChildFs) of
                error -> false;
                {ok, CRo} ->
                    lists:all(
                        fun(C) ->
                            lists:any(fun(P) -> fs_prefix_contains(P, C) end, PRo)
                                andalso not lists:any(fun(D) -> fs_prefix_contains(D, C) end, PFSDeny)
                        end,
                        CRo
                    )
            end
    end,
    case DenyOk andalso RoOk of
        true -> ok;
        false -> {error, grant_denied}
    end.

%%--------------------------------------------------------------------
%% Call Enforcement (`check_call`)
%%--------------------------------------------------------------------

unpack_target(Method0, Target) when is_map(Target) ->
    RepoOpt = case get_first(Target, [<<"repo">>, repo], undefined) of
        undefined -> undefined;
        R -> to_bin(R)
    end,
    ExtraProtected = [to_bin(P) || P <- to_list_safe(get_first(Target, [<<"protected_paths">>, protected_paths], []))],
    Paths = extract_paths_from_args(normalize_method(Method0), Target),
    {RepoOpt, Paths, ExtraProtected};
unpack_target(_Method0, {Repo, Paths}) when (is_binary(Repo) orelse is_list(Repo)) andalso is_list(Paths) ->
    {to_bin(Repo), Paths, []};
unpack_target(_Method0, {Repo, Paths, ExtraProtected}) ->
    {maybe_bin(Repo), to_list_safe(Paths), [to_bin(P) || P <- to_list_safe(ExtraProtected)]};
unpack_target(_Method0, Path) when is_binary(Path) ->
    {undefined, [Path], []};
unpack_target(_Method0, Paths) when is_list(Paths) ->
    case is_char_string(Paths) of
        true -> {undefined, [unicode:characters_to_binary(Paths)], []};
        false -> {undefined, Paths, []}
    end;
unpack_target(_Method0, _) ->
    {undefined, [], []}.

extract_paths_from_args(Method, Args) ->
    case get_first(Args, [<<"paths">>, paths], undefined) of
        List when is_list(List) ->
            case is_char_string(List) of
                true -> [unicode:characters_to_binary(List)];
                false -> extract_path_items(List)
            end;
        _ ->
            extract_method_specific_paths(Method, Args)
    end.

extract_path_items(Items) ->
    lists:flatmap(
        fun
            (B) when is_binary(B) -> [B];
            (S) when is_list(S) -> [to_bin(S)];
            (M) when is_map(M) ->
                P1 = get_first(M, [<<"path">>, path], undefined),
                P2 = get_first(M, [<<"old_path">>, old_path], undefined),
                P3 = get_first(M, [<<"new_path">>, new_path], undefined),
                [to_bin(P) || P <- [P1, P2, P3], P =/= undefined];
            (_) -> []
        end,
        Items
    ).

extract_method_specific_paths(<<"commit">>, Args) ->
    Edits = to_list_safe(get_first(Args, [<<"edits">>, edits], [])),
    extract_path_items(Edits);
extract_method_specific_paths(<<"split_change">>, Args) ->
    Items = to_list_safe(get_first(Args, [<<"paths_or_hunks">>, paths_or_hunks], [])),
    extract_path_items(Items);
extract_method_specific_paths(Method, Args) when Method =:= <<"list">>; Method =:= <<"ls">> ->
    case get_first(Args, [<<"dir">>, dir, <<"path">>, path], undefined) of
        undefined -> [<<>>];
        D -> [to_bin(D)]
    end;
extract_method_specific_paths(Method, Args) ->
    case is_forge_method(Method) of
        true ->
            case get_first(Args, [<<"path_scope">>, path_scope], undefined) of
                undefined -> [];
                null -> [];
                <<>> -> [];
                "" -> [];
                PS -> [to_bin(PS)]
            end;
        false ->
            case get_first(Args, [<<"path">>, path], undefined) of
                undefined -> [];
                P -> [to_bin(P)]
            end
    end.

check_call_impl(GrantTerm, RepoOpt, Method0, RawPaths, ExtraProtected) ->
    check_call_impl(GrantTerm, RepoOpt, Method0, RawPaths, ExtraProtected, #{}).

check_call_impl(GrantTerm, RepoOpt, Method0, RawPaths, ExtraProtected, ArgsMap) ->
    case parse(GrantTerm) of
        {error, _} ->
            {error, grant_denied};
        {ok, G} ->
            Method = normalize_method(Method0),
            case is_forbidden_agent_op(Method) of
                true ->
                    {error, grant_denied};
                false ->
                    Mutating = is_mutating_method(Method),
                    case check_cli_allowed(maps:get(cli_allow, G), Method, ArgsMap) of
                        false ->
                            {error, grant_denied};
                        true ->
                            case Mutating andalso maps:get(profile, G) =:= read_only of
                                true ->
                                    {error, grant_denied};
                                false ->
                                    case check_repo_allowed(maps:get(repos, G), RepoOpt) of
                                        false ->
                                            {error, grant_denied};
                                        true ->
                                            check_paths_for_method(G, Method, Mutating, RawPaths, ExtraProtected)
                                    end
                            end
                    end
            end
    end.

%% §5.1 / §9.1: Agents may never fetch objects by hash or perform user/machine/host/ws/cache admin ops.
is_forbidden_agent_op(<<"fetch_obj">>) -> true;
is_forbidden_agent_op(<<"get_obj_start">>) -> true;
is_forbidden_agent_op(<<"get_obj_chunk">>) -> true;
is_forbidden_agent_op(<<"get_obj_end">>) -> true;
is_forbidden_agent_op(<<"exec_run">>) -> true;
is_forbidden_agent_op(<<"ws_", _/binary>>) -> true;
is_forbidden_agent_op(<<"action_cache_store">>) -> true;
is_forbidden_agent_op(<<"action_cache_lookup">>) -> true;
is_forbidden_agent_op(<<"evict_cache">>) -> true;
is_forbidden_agent_op(<<"disk_stat">>) -> true;
is_forbidden_agent_op(<<"notify_direct_push">>) -> true;
is_forbidden_agent_op(<<"purge">>) -> true;
is_forbidden_agent_op(<<"purge_blob">>) -> true;
is_forbidden_agent_op(<<"attachment:purge">>) -> true;
is_forbidden_agent_op(<<"attachment_purge">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_purge">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_purge_outbox_list">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_purge_outbox_ack">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_list_deks">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_rewrap">>) -> true;
is_forbidden_agent_op(<<"attachment_s3_reap_orphans">>) -> true;
is_forbidden_agent_op(<<"content:delete">>) -> true;
is_forbidden_agent_op(<<"acl:reload">>) -> true;
is_forbidden_agent_op(<<"change:approve">>) -> true;
is_forbidden_agent_op(<<"forge_on_change_landed">>) -> true;
is_forbidden_agent_op(<<"user_add">>) -> true;
is_forbidden_agent_op(<<"user_set_login_key">>) -> true;
is_forbidden_agent_op(<<"user_disable">>) -> true;
is_forbidden_agent_op(<<"machine_pair">>) -> true;
is_forbidden_agent_op(<<"machine_revoke">>) -> true;
is_forbidden_agent_op(<<"machine_hello">>) -> true;
is_forbidden_agent_op(<<"reload_acls">>) -> true;
is_forbidden_agent_op(<<"sccache_get">>) -> true;
is_forbidden_agent_op(<<"web_login_mint">>) -> true;
is_forbidden_agent_op(<<"web_logout_all">>) -> true;
is_forbidden_agent_op(<<"webauthn_", _/binary>>) -> true;
is_forbidden_agent_op(_) -> false.

is_forge_method(<<"thread_create">>) -> true;
is_forge_method(<<"thread_list">>) -> true;
is_forge_method(<<"thread_get">>) -> true;
is_forge_method(<<"thread_edit">>) -> true;
is_forge_method(<<"thread_post_create">>) -> true;
is_forge_method(<<"thread_link_change">>) -> true;
is_forge_method(<<"thread_close">>) -> true;
is_forge_method(<<"thread_reopen">>) -> true;
is_forge_method(<<"thread_promote">>) -> true;
is_forge_method(<<"thread_accept_answer">>) -> true;
is_forge_method(<<"thread_lock">>) -> true;
is_forge_method(<<"attachment_stage">>) -> true;
is_forge_method(<<"attachment_upload_init">>) -> true;
is_forge_method(<<"attachment_upload_chunk">>) -> true;
is_forge_method(<<"attachment_upload_finish">>) -> true;
is_forge_method(<<"attachment_info">>) -> true;
is_forge_method(<<"attachment_s3_stage">>) -> true;
is_forge_method(<<"attachment_s3_complete">>) -> true;
is_forge_method(<<"attachment_s3_read_meta">>) -> true;
is_forge_method(_) -> false.

has_triage_fields(ArgsMap) when is_map(ArgsMap) ->
    (maps:get(<<"labels">>, ArgsMap, maps:get(labels, ArgsMap, undefined)) =/= undefined)
        orelse (maps:get(<<"assignees">>, ArgsMap, maps:get(assignees, ArgsMap, undefined)) =/= undefined);
has_triage_fields(_) ->
    false.

is_gated_forge_op(<<"thread_close">>, _ArgsMap) -> true;
is_gated_forge_op(<<"thread_reopen">>, _ArgsMap) -> true;
is_gated_forge_op(<<"thread_promote">>, _ArgsMap) -> true;
is_gated_forge_op(<<"thread_accept_answer">>, _ArgsMap) -> true;
is_gated_forge_op(<<"thread_lock">>, _ArgsMap) -> true;
is_gated_forge_op(<<"thread_edit">>, ArgsMap) -> has_triage_fields(ArgsMap);
is_gated_forge_op(_, _) -> false.

forge_scope_aliases(<<"thread_list">>, _Args) -> [<<"issue:read">>, <<"discussion:read">>];
forge_scope_aliases(<<"thread_get">>, _Args) -> [<<"issue:read">>, <<"discussion:read">>];
forge_scope_aliases(<<"attachment_info">>, _Args) -> [<<"attachment:read">>];
forge_scope_aliases(<<"attachment_s3_read_meta">>, _Args) -> [<<"attachment:read">>];
forge_scope_aliases(<<"stream_blob">>, _Args) -> [<<"attachment:read">>];
forge_scope_aliases(<<"thread_create">>, _Args) -> [<<"issue:create">>, <<"discussion:comment">>];
forge_scope_aliases(<<"thread_post_create">>, _Args) -> [<<"issue:comment">>, <<"discussion:comment">>];
forge_scope_aliases(<<"thread_edit">>, Args) ->
    case has_triage_fields(Args) of
        true -> [<<"issue:triage">>];
        false -> [<<"issue:create">>, <<"discussion:comment">>]
    end;
forge_scope_aliases(<<"thread_link_change">>, _Args) -> [<<"issue:link">>];
forge_scope_aliases(<<"thread_close">>, _Args) -> [<<"issue:close">>];
forge_scope_aliases(<<"thread_reopen">>, _Args) -> [<<"issue:reopen">>];
forge_scope_aliases(<<"thread_promote">>, _Args) -> [<<"issue:triage">>];
forge_scope_aliases(<<"thread_accept_answer">>, _Args) -> [<<"discussion:accept_answer">>];
forge_scope_aliases(<<"thread_lock">>, _Args) -> [<<"discussion:lock">>];
forge_scope_aliases(<<"attachment_stage">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(<<"attachment_upload_init">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(<<"attachment_upload_chunk">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(<<"attachment_upload_finish">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(<<"attachment_s3_stage">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(<<"attachment_s3_complete">>, _Args) -> [<<"attachment:upload">>];
forge_scope_aliases(_, _Args) -> [].

check_cli_allowed(all, Method, ArgsMap) ->
    not is_gated_forge_op(Method, ArgsMap);
check_cli_allowed(Allowed, Method, ArgsMap) when is_list(Allowed) ->
    lists:member(Method, Allowed)
        orelse lists:member(<<"*">>, Allowed)
        orelse lists:any(
            fun(Alias) -> lists:member(Alias, Allowed) end,
            forge_scope_aliases(Method, ArgsMap)
        ).

check_repo_allowed(all, _RepoOpt) ->
    true;
check_repo_allowed([], _RepoOpt) ->
    false;
check_repo_allowed(_Allowed, undefined) ->
    false;
check_repo_allowed(Allowed, Repo) when is_list(Allowed) ->
    lists:member(to_bin(Repo), Allowed).

check_paths_for_method(G, Method, true, [], _ExtraProtected) ->
    case is_forge_method(Method) of
        true ->
            ok;
        false ->
            %% Non-forge mutating calls with no explicit file paths require non-empty rw capability.
            case maps:get(rw, G) of
                [] -> {error, grant_denied};
                _ -> ok
            end
    end;
check_paths_for_method(_G, _Method, false, [], _ExtraProtected) ->
    ok;
check_paths_for_method(G, Method, Mutating, [RawP | Rest], ExtraProtected) ->
    PBin = to_bin(RawP),
    case (not Mutating) andalso is_filter_glob_method(Method) andalso has_glob_meta(PBin) of
        true ->
            case validate_filter_glob(PBin) of
                {error, PathErr} ->
                    {error, PathErr};
                {ok, GlobPrefix} ->
                    Deny = maps:get(deny, G),
                    ReadSet = maps:get(ro, G) ++ maps:get(rw, G),
                    Allowed = (not prefixes_cover(Deny, GlobPrefix))
                        andalso (prefixes_cover(ReadSet, GlobPrefix)
                                 orelse prefixes_exist_below(ReadSet, Deny, GlobPrefix)),
                    case Allowed of
                        true -> check_paths_for_method(G, Method, Mutating, Rest, ExtraProtected);
                        false -> {error, grant_denied}
                    end
            end;
        false ->
            IsListDir = (Method =:= <<"list">> orelse Method =:= <<"ls">>) andalso (PBin =:= <<>> orelse PBin =:= <<"/">>),
            case validate_call_path(PBin, IsListDir) of
                {error, PathErr} ->
                    {error, PathErr};
                {ok, NormPath} ->
                    Deny = maps:get(deny, G),
                    case prefixes_cover(Deny, NormPath) of
                        true ->
                            {error, grant_denied};
                        false ->
                            Allowed = case Mutating andalso not is_forge_method(Method) of
                                true ->
                                    (not is_protected_path(NormPath, ExtraProtected))
                                        andalso prefixes_cover(maps:get(rw, G), NormPath);
                                false ->
                                    ReadSet = maps:get(ro, G) ++ maps:get(rw, G),
                                    case Method =:= <<"list">> orelse Method =:= <<"ls">> of
                                        true ->
                                            prefixes_cover(ReadSet, NormPath)
                                                orelse prefixes_exist_below(ReadSet, Deny, NormPath);
                                        false ->
                                            prefixes_cover(ReadSet, NormPath)
                                    end
                            end,
                            case Allowed of
                                true -> check_paths_for_method(G, Method, Mutating, Rest, ExtraProtected);
                                false -> {error, grant_denied}
                            end
                    end
            end
    end.

-spec is_filter_glob_method(binary()) -> boolean().
is_filter_glob_method(<<"search">>) -> true;
is_filter_glob_method(<<"symbols">>) -> true;
is_filter_glob_method(<<"map">>) -> true;
is_filter_glob_method(<<"impact">>) -> true;
is_filter_glob_method(_) -> false.

-spec has_glob_meta(binary()) -> boolean().
has_glob_meta(Bin) ->
    binary:match(Bin, [<<"*">>, <<"?">>, <<"[">>, <<"{">>]) =/= nomatch.

-spec validate_filter_glob(binary()) -> {ok, binary()} | {error, path_invalid}.
validate_filter_glob(<<>>) ->
    {error, path_invalid};
validate_filter_glob(PBin) ->
    case has_ctrl_or_backslash(PBin) orelse has_drive_prefix(PBin) of
        true ->
            {error, path_invalid};
        false ->
            S = byte_size(PBin),
            case binary:at(PBin, 0) =:= $/ orelse binary:at(PBin, S - 1) =:= $/ of
                true ->
                    {error, path_invalid};
                false ->
                    Segs = binary:split(PBin, <<"/">>, [global]),
                    case lists:any(fun is_invalid_glob_segment/1, Segs) of
                        true ->
                            {error, path_invalid};
                        false ->
                            LiteralSegs = lists:takewhile(
                                fun(Seg) -> not has_glob_meta(Seg) end,
                                Segs
                            ),
                            Prefix = case LiteralSegs of
                                [] -> <<>>;
                                _ -> iolist_to_binary(lists:join(<<"/">>, LiteralSegs))
                            end,
                            {ok, Prefix}
                    end
            end
    end.

-spec is_invalid_glob_segment(binary()) -> boolean().
is_invalid_glob_segment(Seg) ->
    is_invalid_segment(Seg) orelse has_dot_brace_branch(Seg).

-spec has_dot_brace_branch(binary()) -> boolean().
has_dot_brace_branch(Seg) ->
    case binary:match(Seg, <<"{">>) of
        nomatch ->
            false;
        {Start, 1} ->
            Rest = binary:part(Seg, Start + 1, byte_size(Seg) - Start - 1),
            case binary:split(Rest, <<"}">>) of
                [Inner, Tail] ->
                    Branches = binary:split(Inner, <<",">>, [global]),
                    lists:any(fun(B) -> B =:= <<".">> orelse B =:= <<"..">> end, Branches)
                        orelse has_dot_brace_branch(Tail);
                _ ->
                    false
            end
    end.

-spec has_ctrl_or_backslash(binary()) -> boolean().
has_ctrl_or_backslash(<<>>) -> false;
has_ctrl_or_backslash(<<C, _Rest/binary>>) when C < 32; C =:= 127; C =:= $\\ -> true;
has_ctrl_or_backslash(<<_, Rest/binary>>) -> has_ctrl_or_backslash(Rest).

-spec has_drive_prefix(binary()) -> boolean().
has_drive_prefix(<<C, $:, _/binary>>) when (C >= $A andalso C =< $Z); (C >= $a andalso C =< $z) -> true;
has_drive_prefix(_) -> false.

validate_call_path(_PBin, true) ->
    {ok, <<>>};
validate_call_path(PBin0, false) ->
    case has_ctrl_or_backslash(PBin0) orelse has_drive_prefix(PBin0) of
        true ->
            {error, path_invalid};
        false ->
            Trimmed = trim_slashes(PBin0),
            case Trimmed of
                <<>> ->
                    {error, path_invalid};
                _ ->
                    Segs = binary:split(Trimmed, <<"/">>, [global]),
                    case lists:any(fun is_invalid_segment/1, Segs) of
                        true -> {error, path_invalid};
                        false -> {ok, Trimmed}
                    end
            end
    end.

is_invalid_segment(<<>>) -> true;
is_invalid_segment(<<".">>) -> true;
is_invalid_segment(<<"..">>) -> true;
is_invalid_segment(<<".wot-ws">>) -> true;
is_invalid_segment(Seg) ->
    Lower = string:lowercase(string:trim(Seg, trailing, ". ")),
    case Lower of
        <<".git">> -> true;
        <<".git~", Rest/binary>> -> is_83_digits(Rest);
        <<"git~", Rest/binary>> -> is_83_digits(Rest);
        _ -> false
    end.

is_83_digits(Rest) ->
    [Digits | _] = binary:split(Rest, <<".">>),
    byte_size(Digits) > 0 andalso
        lists:all(fun(B) -> B >= $0 andalso B =< $9 end, binary_to_list(Digits)).

%%--------------------------------------------------------------------
%% Prefix & Glob Matching Helpers
%%--------------------------------------------------------------------

norm_prefix(<<>>) -> <<>>;
norm_prefix(<<"/">>) -> <<>>;
norm_prefix(Bin) -> trim_slashes(Bin).

trim_leading_slashes(<<"/", Rest/binary>>) -> trim_leading_slashes(Rest);
trim_leading_slashes(Bin) -> Bin.

trim_slashes(Bin0) ->
    Bin1 = trim_leading_slashes(Bin0),
    trim_trailing_slashes(Bin1).

trim_trailing_slashes(<<>>) ->
    <<>>;
trim_trailing_slashes(Bin) ->
    Size = byte_size(Bin),
    case binary:at(Bin, Size - 1) of
        $/ -> trim_trailing_slashes(binary:part(Bin, 0, Size - 1));
        _ -> Bin
    end.

prefix_contains(<<>>, _Candidate) ->
    true;
prefix_contains(Parent0, Candidate0) ->
    P = norm_prefix(Parent0),
    C = norm_prefix(Candidate0),
    case P of
        <<>> ->
            true;
        _ ->
            PSize = byte_size(P),
            C =:= P orelse
                (byte_size(C) > PSize andalso
                 binary:part(C, 0, PSize + 1) =:= <<P/binary, "/">>)
    end.

prefixes_cover(Prefixes, Candidate) ->
    lists:any(fun(P) -> prefix_contains(P, Candidate) end, Prefixes).

prefixes_exist_below(ReadPrefixes, DenyPrefixes, Dir) ->
    lists:any(
        fun(P) ->
            P =/= <<>> andalso prefix_contains(Dir, P) andalso not prefixes_cover(DenyPrefixes, P)
        end,
        ReadPrefixes
    ).

intersect_prefixes(ListA, ListB) ->
    Pairs = [
        case prefix_contains(A, B) of
            true -> {true, B};
            false ->
                case prefix_contains(B, A) of
                    true -> {true, A};
                    false -> false
                end
        end
        || A <- ListA, B <- ListB
    ],
    dedup_preserve([P || {true, P} <- Pairs]).

%%--------------------------------------------------------------------
%% Minimal RFC 8949 Core Deterministic CBOR Codec for `grant_cbor`
%%--------------------------------------------------------------------

cbor_encode_int_map(Pairs) ->
    EncodedPairs = lists:map(
        fun({K, V}) ->
            KB = cbor_encode_val({uint, K}),
            VB = cbor_encode_val(V),
            {KB, VB}
        end,
        Pairs
    ),
    Sorted = lists:sort(fun({KA, _}, {KB, _}) -> KA =< KB end, EncodedPairs),
    Head = cbor_head(5, length(Sorted)),
    iolist_to_binary([Head | [[KA, VA] || {KA, VA} <- Sorted]]).

cbor_encode_val({uint, N}) when is_integer(N), N >= 0 ->
    cbor_head(0, N);
cbor_encode_val({text, Bin}) when is_binary(Bin) ->
    [cbor_head(3, byte_size(Bin)), Bin];
cbor_encode_val({bytes, Bin}) when is_binary(Bin) ->
    [cbor_head(2, byte_size(Bin)), Bin];
cbor_encode_val({bool, false}) ->
    <<16#f4>>;
cbor_encode_val({bool, true}) ->
    <<16#f5>>;
cbor_encode_val({array, Items}) when is_list(Items) ->
    [cbor_head(4, length(Items)) | [cbor_encode_val(I) || I <- Items]].

cbor_head(Major, N) when N < 24 ->
    <<Major:3, N:5>>;
cbor_head(Major, N) when N =< 16#ff ->
    <<Major:3, 24:5, N:8/big>>;
cbor_head(Major, N) when N =< 16#ffff ->
    <<Major:3, 25:5, N:16/big>>;
cbor_head(Major, N) when N =< 16#ffffffff ->
    <<Major:3, 26:5, N:32/big>>;
cbor_head(Major, N) ->
    <<Major:3, 27:5, N:64/big>>.

cbor_decode_exact(Bin) ->
    {Val, <<>>} = cbor_decode_item(Bin),
    Val.

cbor_decode_item(<<Major:3, Ai:5, Rest0/binary>>) ->
    {Arg, Rest} = cbor_decode_arg(Ai, Rest0),
    case Major of
        0 ->
            {Arg, Rest};
        1 ->
            {-1 - Arg, Rest};
        2 ->
            <<B:Arg/binary, Tail/binary>> = Rest,
            {{bytes, B}, Tail};
        3 ->
            <<T:Arg/binary, Tail/binary>> = Rest,
            case unicode:characters_to_binary(T, utf8, utf8) of
                T -> {{text, T}, Tail};
                _ -> erlang:error(invalid_utf8)
            end;
        4 ->
            {Items, Tail} = cbor_decode_n(Arg, Rest, []),
            {{array, Items}, Tail};
        5 ->
            {Pairs, Tail} = cbor_decode_pairs(Arg, Rest, <<>>, []),
            {{map, Pairs}, Tail};
        7 when Ai =:= 20 ->
            {{bool, false}, Rest};
        7 when Ai =:= 21 ->
            {{bool, true}, Rest}
    end.

cbor_decode_arg(Ai, Rest) when Ai < 24 ->
    {Ai, Rest};
cbor_decode_arg(24, <<N:8/big, Rest/binary>>) when N >= 24 ->
    {N, Rest};
cbor_decode_arg(25, <<N:16/big, Rest/binary>>) when N > 16#ff ->
    {N, Rest};
cbor_decode_arg(26, <<N:32/big, Rest/binary>>) when N > 16#ffff ->
    {N, Rest};
cbor_decode_arg(27, <<N:64/big, Rest/binary>>) when N > 16#ffffffff ->
    {N, Rest}.

cbor_decode_n(0, Rest, Acc) ->
    {lists:reverse(Acc), Rest};
cbor_decode_n(N, Rest, Acc) ->
    {Item, Rest1} = cbor_decode_item(Rest),
    cbor_decode_n(N - 1, Rest1, [Item | Acc]).

cbor_decode_pairs(0, Rest, _PrevKeyBytes, Acc) ->
    {lists:reverse(Acc), Rest};
cbor_decode_pairs(N, Rest, PrevKeyBytes, Acc) ->
    {Key, Rest1} = cbor_decode_item(Rest),
    KeyLen = byte_size(Rest) - byte_size(Rest1),
    KeyBytes = binary:part(Rest, 0, KeyLen),
    case PrevKeyBytes =/= <<>> andalso KeyBytes =< PrevKeyBytes of
        true -> erlang:error(unsorted_or_duplicate_cbor_keys);
        false -> ok
    end,
    {Val, Rest2} = cbor_decode_item(Rest1),
    cbor_decode_pairs(N - 1, Rest2, KeyBytes, [{Key, Val} | Acc]).

decode_text_list({array, Items}) ->
    [T || {text, T} <- lists:map(fun({text, _} = X) -> X end, Items)].

%%--------------------------------------------------------------------
%% Generic Utilities
%%--------------------------------------------------------------------

normalize_method(M) when is_atom(M) ->
    string:lowercase(atom_to_binary(M, utf8));
normalize_method(M) when is_binary(M) ->
    string:lowercase(M);
normalize_method(M) when is_list(M) ->
    string:lowercase(unicode:characters_to_binary(M)).

get_opt(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, V} -> V;
        error -> maps:get(AtomKey, Map, Default)
    end.

get_first(_Map, [], Default) ->
    Default;
get_first(Map, [K | Rest], Default) ->
    case maps:find(K, Map) of
        {ok, V} -> V;
        error -> get_first(Map, Rest, Default)
    end.

maybe_bin(undefined) -> undefined;
maybe_bin(V) -> to_bin(V).

to_bin(B) when is_binary(B) -> B;
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(I) when is_integer(I) -> integer_to_binary(I).

to_list_safe(L) when is_list(L) -> L;
to_list_safe(undefined) -> [];
to_list_safe(Other) -> [Other].

dedup_preserve(List) ->
    dedup_preserve(List, #{}, []).

dedup_preserve([], _Seen, Acc) ->
    lists:reverse(Acc);
dedup_preserve([H | T], Seen, Acc) ->
    case maps:is_key(H, Seen) of
        true -> dedup_preserve(T, Seen, Acc);
        false -> dedup_preserve(T, Seen#{H => true}, [H | Acc])
    end.
