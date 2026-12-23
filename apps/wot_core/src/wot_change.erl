%%%-------------------------------------------------------------------
%%% @doc Change lifecycle, `OWNERS` evaluation, protected paths, review
%%% comments, handoff, `split_by_owner`, and `export_names`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_change).

-export([
    approve/5,
    comment/4,
    comments/3,
    handoff/5,
    check_owners/4,
    is_protected_path/1,
    is_protected_path/2,
    repo_protected_paths/1,
    split_by_owner/3,
    export_name_set/4,
    export_name_list/2,
    export_name_delete/3,
    %% Shared helpers for wot_land / wot_gc / wot_api
    caller_to_principal/1,
    is_user_own_session/1,
    caller_user_id/1,
    is_root_owner/2
]).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec approve(binary() | string(), binary() | string(), binary() | string(),
              atom() | binary() | string(), term()) ->
    {ok, map()} | {error, term()}.
approve(Repo, ChangeId, RevId, Verdict, Caller) ->
    Args = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"change_id">> => wot_ref:to_bin(ChangeId),
        <<"revision_id">> => format_rev(RevId),
        <<"verdict">> => wot_ref:to_bin(Verdict)
    },
    engine_api_call(<<"approve">>, Caller, Args).

-spec comment(binary() | string(), binary() | string(), map(), term()) ->
    {ok, map()} | {error, term()}.
comment(Repo, ChangeId, Args0, Caller) when is_map(Args0) ->
    Args1 = normalize_binary_keys(Args0),
    Args = Args1#{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"change_id">> => wot_ref:to_bin(ChangeId)
    },
    engine_api_call(<<"comment">>, Caller, Args).

-spec comments(binary() | string(), binary() | string(), term()) ->
    {ok, map()} | {error, term()}.
comments(Repo, ChangeId, Caller) ->
    Args = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"change_id">> => wot_ref:to_bin(ChangeId)
    },
    engine_api_call(<<"comments">>, Caller, Args).

-spec handoff(binary() | string(), binary() | string(), binary() | string(),
              binary() | string() | undefined, term()) ->
    {ok, map()} | {error, term()}.
handoff(Repo, ChangeId, TargetPrincipal, Note, Caller) ->
    Args0 = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"change_id">> => wot_ref:to_bin(ChangeId),
        <<"target">> => wot_ref:to_bin(TargetPrincipal)
    },
    Args = case Note of
        undefined -> Args0;
        null -> Args0;
        <<>> -> Args0;
        "" -> Args0;
        _ -> Args0#{<<"note">> => wot_ref:to_bin(Note)}
    end,
    engine_api_call(<<"handoff">>, Caller, Args).

-spec split_by_owner(binary() | string(), binary() | string(), term()) ->
    {ok, map()} | {error, term()}.
split_by_owner(Repo, ChangeId, Caller) ->
    Args = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"change_id">> => wot_ref:to_bin(ChangeId)
    },
    engine_api_call(<<"split_by_owner">>, Caller, Args).

-spec export_name_set(binary() | string(), binary() | string(), binary() | string(), term()) ->
    {ok, map()} | {error, term()}.
export_name_set(Repo, Name, ChangeId, Caller) ->
    Args = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"name">> => wot_ref:to_bin(Name),
        <<"change_id">> => wot_ref:to_bin(ChangeId)
    },
    engine_api_call(<<"export_name_set">>, Caller, Args).

-spec export_name_list(binary() | string(), term()) -> {ok, map()} | {error, term()}.
export_name_list(Repo, Caller) ->
    Args = #{<<"repo">> => wot_ref:to_bin(Repo)},
    engine_api_call(<<"export_name_list">>, Caller, Args).

-spec export_name_delete(binary() | string(), binary() | string(), term()) ->
    {ok, map()} | {error, term()}.
export_name_delete(Repo, Name, Caller) ->
    Args = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"name">> => wot_ref:to_bin(Name)
    },
    engine_api_call(<<"export_name_delete">>, Caller, Args).

-spec is_protected_path(binary() | string()) -> boolean().
is_protected_path(Path) ->
    is_protected_path(Path, []).

-spec is_protected_path(binary() | string(), [binary() | string()]) -> boolean().
is_protected_path(Path, CustomGlobs) when is_list(CustomGlobs) ->
    Norm = normalize_logical_path(wot_ref:to_bin(Path)),
    case is_builtin_protected(Norm) of
        true ->
            true;
        false ->
            RawTrim = trim_leading_slashes(wot_ref:to_bin(Path)),
            lists:any(
                fun(Glob) ->
                    G = wot_ref:to_bin(Glob),
                    glob_matches(G, Norm) orelse glob_matches(G, RawTrim)
                end,
                CustomGlobs
            )
    end.

%%--------------------------------------------------------------------
%% OWNERS verification (main@tip ONLY, self_approve, auto_approve_if)
%%--------------------------------------------------------------------

-record(approvals, {
    user_approvers = [] :: [binary()],
    agent_approved = false :: boolean(),
    blocked = false :: boolean()
}).

-spec check_owners(binary() | string(), [binary() | string()], map() | binary() | undefined, term()) ->
    {ok, map()} | {error, term()}.
check_owners(Repo, Paths, DiffRev, Caller) ->
    RepoBin = wot_ref:to_bin(Repo),
    NormPaths = [trim_leading_slashes(wot_ref:to_bin(P)) || P <- Paths],
    RepoCfg = load_tip_repo_config(RepoBin, Caller),
    CustomGlobs = maps:get(protected_paths, RepoCfg, []),
    DefaultAuto = maps:get(auto_approve_if, RepoCfg, <<"none">>),
    DefaultSelf = maps:get(self_approve, RepoCfg, true),
    Groups = load_acls_groups(),
    BrainOwners = brain_owners_list(Caller),
    Approvals = extract_approvals(DiffRev),
    ChecksPassed = extract_checks_passed(DiffRev),
    RevBy = extract_rev_by(DiffRev),
    ProtectedList = [P || P <- NormPaths, is_protected_path(P, CustomGlobs)],
    Missing = lists:filtermap(
        fun(Path) ->
            Protected = is_protected_path(Path, CustomGlobs),
            DirRule = resolve_dir_owners(RepoBin, Path, Caller, Groups, BrainOwners, DefaultAuto, DefaultSelf),
            ReqOwners = maps:get(owners, DirRule, []),
            AutoIf = maps:get(auto_approve_if, DirRule, DefaultAuto),
            SelfApp = maps:get(self_approve, DirRule, DefaultSelf),
            OwnerOk = effective_owner_ok(ReqOwners, Approvals#approvals.user_approvers, SelfApp, RevBy),
            AutoOk = case {Protected, AutoIf} of
                {true, _} -> false;
                {false, <<"checks_pass">>} -> ChecksPassed;
                {false, <<"coordinator">>} -> Approvals#approvals.agent_approved;
                _ -> false
            end,
            SelfOk = can_self_approve(Caller, RevBy, ReqOwners, SelfApp),
            case (OwnerOk orelse AutoOk orelse SelfOk) andalso (not Approvals#approvals.blocked) of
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
        <<"satisfied">> => (Missing =:= []) andalso (not Approvals#approvals.blocked),
        <<"missing">> => Missing,
        <<"protected_paths">> => ProtectedList
    }}.

extract_approvals(DiffRev) when is_map(DiffRev) ->
    List = maps:get(<<"approvals">>, DiffRev, maps:get(approvals, DiffRev, [])),
    lists:foldl(
        fun(A, Acc) when is_map(A) ->
            Verdict = string:lowercase(wot_ref:to_bin(maps:get(<<"verdict">>, A, maps:get(verdict, A, <<"approve">>)))),
            ByP = wot_ref:to_bin(maps:get(<<"by_principal">>, A, maps:get(by_principal, A, <<>>))),
            case Verdict of
                <<"approve">> ->
                    case ByP of
                        <<"user:", User/binary>> ->
                            case binary:match(User, <<"<">>) of
                                nomatch -> Acc#approvals{user_approvers = [User | Acc#approvals.user_approvers]};
                                _ -> Acc#approvals{agent_approved = true}
                            end;
                        _ ->
                            Acc#approvals{agent_approved = true}
                    end;
                <<"reject">> ->
                    Acc#approvals{blocked = true};
                <<"request_changes">> ->
                    Acc#approvals{blocked = true};
                <<"requestchanges">> ->
                    Acc#approvals{blocked = true};
                _ ->
                    Acc
            end;
           (_, Acc) -> Acc
        end,
        #approvals{},
        List
    );
extract_approvals(_) ->
    #approvals{}.

extract_checks_passed(DiffRev) when is_map(DiffRev) ->
    case maps:get(<<"checks_passed">>, DiffRev, maps:get(checks_passed, DiffRev, undefined)) of
        true -> true;
        false -> false;
        undefined ->
            Runs = maps:get(<<"checks">>, DiffRev, maps:get(checks, DiffRev, [])),
            (Runs =/= []) andalso lists:all(
                fun(R) -> maps:get(<<"passed">>, R, maps:get(passed, R, false)) =:= true end,
                Runs
            )
    end;
extract_checks_passed(_) ->
    false.

extract_rev_by(DiffRev) when is_map(DiffRev) ->
    maps:get(<<"by">>, DiffRev, maps:get(by, DiffRev, undefined));
extract_rev_by(_) ->
    undefined.

%% Self-approval: NEVER allowed for agent sessions or changes written via agent sessions (§9.1, §22.2 item 5).
effective_owner_ok(ReqOwners, UserApprovers, SelfApp, RevBy) ->
    DirectAuthor = case SelfApp of
        false -> direct_author_uid(RevBy);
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

direct_author_uid(#{<<"user_id">> := Uid, <<"via">> := []}) ->
    wot_ref:to_bin(Uid);
direct_author_uid(#{user_id := Uid, via := []}) ->
    wot_ref:to_bin(Uid);
direct_author_uid(#{<<"user_id">> := Uid} = M) when not is_map_key(<<"via">>, M) ->
    wot_ref:to_bin(Uid);
direct_author_uid(#{user_id := Uid} = M) when not is_map_key(via, M) ->
    wot_ref:to_bin(Uid);
direct_author_uid(<<"user:", Rest/binary>>) ->
    case binary:match(Rest, <<"<">>) of
        nomatch -> Rest;
        _ -> undefined
    end;
direct_author_uid(_) ->
    undefined.

can_self_approve(Caller, RevBy, ReqOwners, SelfApproveEnabled) ->
    case SelfApproveEnabled andalso is_user_own_session(Caller) of
        false ->
            false;
        true ->
            CallerUid = caller_user_id(Caller),
            InOwners = case ReqOwners of
                [] -> false;
                _ -> lists:member(CallerUid, ReqOwners) orelse lists:member(<<"*">>, ReqOwners)
            end,
            RevDirectOk = case RevBy of
                undefined -> true;
                #{<<"user_id">> := Uid, <<"via">> := Via} ->
                    (wot_ref:to_bin(Uid) =:= CallerUid) andalso (Via =:= []);
                #{<<"user_id">> := Uid} ->
                    wot_ref:to_bin(Uid) =:= CallerUid;
                #{user_id := Uid, via := Via} ->
                    (wot_ref:to_bin(Uid) =:= CallerUid) andalso (Via =:= []);
                #{user_id := Uid} ->
                    wot_ref:to_bin(Uid) =:= CallerUid;
                Bin when is_binary(Bin) ->
                    Bin =:= <<"user:", CallerUid/binary>>;
                _ ->
                    false
            end,
            InOwners andalso RevDirectOk
    end.

resolve_dir_owners(RepoBin, Path, Caller, Groups, BrainOwners, DefaultAuto, DefaultSelf) ->
    Dirs = ancestor_dirs(Path),
    Rules = lists:filtermap(
        fun(Dir) ->
            OwnersPath = case Dir of
                <<>> -> <<"OWNERS">>;
                _ -> <<Dir/binary, "/OWNERS">>
            end,
            case read_tip_toml(RepoBin, OwnersPath, Caller) of
                {ok, Map} -> {true, {Dir, Map}};
                error -> false
            end
        end,
        Dirs
    ),
    case Rules of
        [] ->
            #{owners => BrainOwners, auto_approve_if => DefaultAuto, self_approve => DefaultSelf};
        _ ->
            %% Rules ordered deepest-first if ancestor_dirs returns deepest-first; walk from deepest up while inherit=true
            combine_owner_rules(Rules, Groups, BrainOwners, DefaultAuto, DefaultSelf)
    end.

combine_owner_rules(RulesDeepestFirst, Groups, BrainOwners, DefaultAuto, DefaultSelf) ->
    {OwnersAcc, AutoIf, SelfApp, HasExplicit} = collect_inherited_owners(
        RulesDeepestFirst, Groups, [], undefined, undefined, false
    ),
    FinalOwners = case {HasExplicit, OwnersAcc} of
        {false, _} -> BrainOwners;
        {true, []} -> [];
        {true, _} -> lists:usort(OwnersAcc)
    end,
    #{
        owners => FinalOwners,
        auto_approve_if => case AutoIf of undefined -> DefaultAuto; A -> A end,
        self_approve => case SelfApp of undefined -> DefaultSelf; S -> S end
    }.

collect_inherited_owners([], _Groups, Acc, AutoIf, SelfApp, HasExplicit) ->
    {Acc, AutoIf, SelfApp, HasExplicit};
collect_inherited_owners([{_Dir, Rule} | Rest], Groups, Acc, AutoIf, SelfApp, _HasExplicit) ->
    Inherit = maps:get(<<"inherit">>, Rule, true),
    RawOwners = maps:get(<<"owners">>, Rule, []),
    Expanded = expand_owners(RawOwners, Groups),
    Auto1 = case AutoIf of
        undefined -> maps:get(<<"auto_approve_if">>, Rule, undefined);
        _ -> AutoIf
    end,
    Self1 = case SelfApp of
        undefined -> maps:get(<<"self_approve">>, Rule, undefined);
        _ -> SelfApp
    end,
    Acc1 = Expanded ++ Acc,
    case Inherit of
        true -> collect_inherited_owners(Rest, Groups, Acc1, Auto1, Self1, true);
        false -> {Acc1, Auto1, Self1, true}
    end.

expand_owners(RawOwners, Groups) ->
    lists:flatmap(
        fun(O) ->
            Bin = wot_ref:to_bin(O),
            case Bin of
                <<"group:", GName/binary>> ->
                    [wot_ref:to_bin(M) || M <- maps:get(GName, Groups, [])];
                User ->
                    [User]
            end
        end,
        RawOwners
    ).

ancestor_dirs(Path) ->
    Parts = binary:split(Path, <<"/">>, [global]),
    case Parts of
        [] -> [<<>>];
        [_File] -> [<<>>];
        _ ->
            DirParts = lists:droplast(Parts),
            build_dir_prefixes(DirParts, <<>>, [<<>>])
    end.

build_dir_prefixes([], _Cur, Acc) ->
    Acc; %% deepest-first!
build_dir_prefixes([H | T], <<>>, Acc) ->
    build_dir_prefixes(T, H, [H | Acc]);
build_dir_prefixes([H | T], Cur, Acc) ->
    Next = <<Cur/binary, "/", H/binary>>,
    build_dir_prefixes(T, Next, [Next | Acc]).

-spec repo_protected_paths(binary() | string()) -> [binary()].
repo_protected_paths(<<>>) ->
    [];
repo_protected_paths(Repo) ->
    RepoBin = wot_ref:to_bin(Repo),
    Cfg = load_tip_repo_config(RepoBin, undefined),
    FromRepo = [wot_ref:to_bin(P) || P <- maps:get(protected_paths, Cfg, [])],
    FromMeta = case ets:whereis(wot_auth_meta) of
        undefined ->
            [];
        _ ->
            PolGlobs = case ets:lookup(wot_auth_meta, {repo_policy, RepoBin}) of
                [{_, PolMap}] when is_map(PolMap) ->
                    [wot_ref:to_bin(P) || P <- maps:get(protected_paths, PolMap, [])];
                _ ->
                    []
            end,
            AclGlobs = case ets:lookup(wot_auth_meta, acls_map) of
                [{acls_map, #{<<"repos">> := #{RepoBin := RepoEntry}}}] when is_map(RepoEntry) ->
                    [wot_ref:to_bin(P) || P <- maps:get(<<"protected_paths">>, RepoEntry, [])];
                _ ->
                    []
            end,
            PolGlobs ++ AclGlobs
    end,
    lists:usort(FromRepo ++ FromMeta).

load_tip_repo_config(RepoBin, Caller) ->
    WotToml = case read_tip_toml(RepoBin, <<".wot/config.toml">>, Caller) of
        {ok, M1} -> M1;
        error -> #{}
    end,
    Access = maps:get(<<"access">>, WotToml, #{}),
    Ws = maps:get(<<"workspace">>, WotToml, #{}),
    TopProt = maps:get(<<"protected_paths">>, WotToml, maps:get(<<"protected_paths">>, Ws, [])),
    #{
        auto_approve_if => maps:get(<<"auto_approve_if">>, Access, <<"none">>),
        self_approve => maps:get(<<"self_approve">>, Access, true),
        protected_paths => TopProt
    }.

read_tip_toml(RepoBin, Path, _Caller) ->
    Reader = #{
        principal_kind => user,
        user_id => <<"@brain">>,
        user_name => <<"Wot Brain">>,
        user_email => <<"brain@wot.local">>
    },
    case engine_api_call(<<"read">>, Reader, #{<<"repo">> => RepoBin, <<"path">> => Path, <<"at">> => <<"main@tip">>}) of
        {ok, Data, Payload} when is_binary(Payload), byte_size(Payload) > 0 ->
            IsBao = is_bao_encoded(Data),
            parse_toml_bin(extract_bao_data(Payload, IsBao));
        {ok, Data, ExtraFrames} when is_list(ExtraFrames), ExtraFrames =/= [] ->
            TopBao = is_bao_encoded(Data) orelse maps:is_key(<<"chunks">>, Data) orelse maps:is_key(<<"root">>, Data),
            TomlBin = iolist_to_binary([
                extract_bao_data(P, TopBao orelse is_bao_encoded(Hdr))
                || {Hdr, P} <- ExtraFrames
            ]),
            parse_toml_bin(TomlBin);
        _ ->
            error
    end.

is_bao_encoded(Hdr) when is_map(Hdr) ->
    maps:get(<<"encoding">>, Hdr, undefined) =:= <<"bao_v1">>;
is_bao_encoded(_) ->
    false.

extract_bao_data(<<_Flag:8, _Idx:64/big, ProofLen:32/big, _Proof:ProofLen/binary, Data/binary>>, true) ->
    Data;
extract_bao_data(Payload, _) when is_binary(Payload) ->
    Payload.

parse_toml_bin(<<>>) ->
    error;
parse_toml_bin(TomlBin) ->
    case tomerl:parse(TomlBin) of
        {ok, Map} when is_map(Map) -> {ok, Map};
        _ -> error
    end.

load_acls_groups() ->
    Path = application:get_env(wot_core, acls_path, "config/acls.toml"),
    case tomerl:read_file(Path) of
        {ok, #{<<"groups">> := G}} when is_map(G) -> G;
        _ -> #{}
    end.

brain_owners_list(_Caller) ->
    case ets:whereis(wot_auth_users) of
        undefined ->
            [];
        _ ->
            ets:foldl(
                fun(Rec, Acc) when tuple_size(Rec) >= 7 ->
                    %% #user_rec{user_id, ..., brain_owner, disabled}
                    Uid = element(2, Rec),
                    IsBrainOwner = element(6, Rec) =:= true,
                    IsDisabled = element(7, Rec) =:= true,
                    case IsBrainOwner andalso not IsDisabled of
                        true -> [Uid | Acc];
                        false -> Acc
                    end;
                   (_, Acc) ->
                    Acc
                end,
                [],
                wot_auth_users
            )
    end.

-spec is_root_owner(binary() | string(), term()) -> boolean().
is_root_owner(Repo, Caller) ->
    case is_user_own_session(Caller) of
        false ->
            false;
        true ->
            Uid = caller_user_id(Caller),
            RepoBin = wot_ref:to_bin(Repo),
            Groups = load_acls_groups(),
            case read_tip_toml(RepoBin, <<"OWNERS">>, Caller) of
                {ok, Rule} ->
                    Owners = expand_owners(maps:get(<<"owners">>, Rule, []), Groups),
                    lists:member(Uid, Owners) orelse lists:member(<<"*">>, Owners);
                error ->
                    %% Fallback to brain_owner_bool when repository has no root OWNERS (§9.1)
                    is_brain_owner_caller(Caller)
            end
    end.

is_brain_owner_caller(Caller) ->
    Uid = caller_user_id(Caller),
    case {Uid, ets:whereis(wot_auth_users)} of
        {B, Tab} when is_binary(B), Tab =/= undefined ->
            case ets:lookup(wot_auth_users, B) of
                [Rec] when tuple_size(Rec) >= 7 ->
                    (element(6, Rec) =:= true) andalso (element(7, Rec) =/= true);
                [] ->
                    explicit_brain_owner_flag(Caller, false)
            end;
        _ ->
            explicit_brain_owner_flag(Caller, true)
    end.

explicit_brain_owner_flag(Caller, Default) when is_map(Caller) ->
    maps:get(<<"brain_owner">>, Caller, maps:get(brain_owner, Caller, Default)) =:= true;
explicit_brain_owner_flag(_, Default) ->
    Default.

%%--------------------------------------------------------------------
%% Protected path & glob matching (§4.3, §9.2)
%%--------------------------------------------------------------------

is_builtin_protected(Path) ->
    case normalize_logical_segments(Path) of
        [] ->
            false;
        Segs ->
            Folded = [to_casefold_bin(S) || S <- Segs],
            hd(Folded) =:= <<".wot">> orelse lists:last(Folded) =:= <<"owners">>
    end.

normalize_logical_path(Path) ->
    Segs = normalize_logical_segments(Path),
    iolist_to_binary(lists:join(<<"/">>, Segs)).

normalize_logical_segments(Path0) ->
    NormalizedSep = binary:replace(wot_ref:to_bin(Path0), <<"\\">>, <<"/">>, [global]),
    Parts = binary:split(NormalizedSep, <<"/">>, [global]),
    lists:reverse(lists:foldl(
        fun
            (<<>>, Acc) -> Acc;
            (<<".">>, Acc) -> Acc;
            (<<"..">>, []) -> [];
            (<<"..">>, [_ | Rest]) -> Rest;
            (Seg, Acc) -> [Seg | Acc]
        end,
        [],
        Parts
    )).

to_casefold_bin(Bin) ->
    List = unicode:characters_to_list(Bin),
    Folded = string:casefold(List),
    unicode:characters_to_binary(Folded).

trim_leading_slashes(<<"/", Rest/binary>>) -> trim_leading_slashes(Rest);
trim_leading_slashes(Bin) -> Bin.

glob_matches(GlobBin, PathBin) ->
    RegexStr = glob_to_regex(unicode:characters_to_list(GlobBin)),
    case re:run(PathBin, RegexStr, [{capture, none}, unicode]) of
        match -> true;
        nomatch -> false
    end.

glob_to_regex(Glob) ->
    "^" ++ glob_to_regex_body(Glob) ++ "$".

glob_to_regex_body([]) -> [];
glob_to_regex_body([$*, $*, $/ | Rest]) -> "(?:.+/)?" ++ glob_to_regex_body(Rest);
glob_to_regex_body([$*, $* | Rest]) -> ".*" ++ glob_to_regex_body(Rest);
glob_to_regex_body([$* | Rest]) -> "[^/]*" ++ glob_to_regex_body(Rest);
glob_to_regex_body([$? | Rest]) -> "[^/]" ++ glob_to_regex_body(Rest);
glob_to_regex_body([C | Rest]) ->
    Esc = case lists:member(C, ".+^$()[]{}|\\") of
        true -> [$\\, C];
        false -> [C]
    end,
    Esc ++ glob_to_regex_body(Rest).

%%--------------------------------------------------------------------
%% Caller principal encoding & session helpers
%%--------------------------------------------------------------------

-spec is_user_own_session(term()) -> boolean().
is_user_own_session(Caller) when is_map(Caller) ->
    Kind = maps:get(<<"principal_kind">>, Caller, maps:get(principal_kind, Caller, undefined)),
    Via = maps:get(<<"via">>, Caller, maps:get(via, Caller, [])),
    IsUserKind = (Kind =:= user) orelse (Kind =:= <<"user">>) orelse (Kind =:= <<"User">>) orelse (Kind =:= 0),
    IsUserKind andalso (Via =:= []);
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
    case maps:get(<<"user_id">>, Caller, maps:get(user_id, Caller, undefined)) of
        undefined -> undefined;
        V -> wot_ref:to_bin(V)
    end;
caller_user_id(<<"user:", Uid/binary>>) ->
    Uid;
caller_user_id(Caller) when is_binary(Caller) ->
    try json:decode(Caller) of
        Map when is_map(Map) -> caller_user_id(Map);
        _ -> undefined
    catch
        _:_ -> undefined
    end;
caller_user_id(_) ->
    undefined.

-spec caller_to_principal(term()) -> binary().
caller_to_principal(<<"token:", _/binary>> = Bin) ->
    Bin;
caller_to_principal(<<"token_sha256:", _/binary>> = Bin) ->
    Bin;
caller_to_principal(<<"{", _/binary>> = JsonBin) ->
    JsonBin;
caller_to_principal(Caller) when is_list(Caller) ->
    case io_lib:printable_unicode_list(Caller) of
        true -> caller_to_principal(list_to_binary(Caller));
        false -> caller_to_principal(maps:from_list(Caller))
    end;
caller_to_principal(Caller) when is_map(Caller) ->
    case maps:get(<<"token">>, Caller, maps:get(token, Caller, undefined)) of
        Tok when is_binary(Tok) ->
            <<"token:", Tok/binary>>;
        _ ->
            Kind = normalize_principal_kind(
                maps:get(<<"principal_kind">>, Caller, maps:get(principal_kind, Caller, user))
            ),
            Uid = wot_ref:to_bin(maps:get(<<"user_id">>, Caller, maps:get(user_id, Caller, <<"anonymous">>))),
            UName = wot_ref:to_bin(maps:get(<<"user_name">>, Caller, maps:get(user_name, Caller, Uid))),
            UEmail = wot_ref:to_bin(maps:get(<<"user_email">>, Caller, maps:get(user_email, Caller, <<Uid/binary, "@wot.local">>))),
            Via = normalize_via(maps:get(<<"via">>, Caller, maps:get(via, Caller, []))),
            Grant = normalize_grant(maps:get(<<"grant">>, Caller, maps:get(grant, Caller, #{}))),
            NowNs = erlang:system_time(nanosecond),
            ExpNs = maps:get(<<"expires_ns">>, Caller, maps:get(expires_ns, Caller, NowNs + 3600000000000)),
            Revoked = maps:get(<<"revoked">>, Caller, maps:get(revoked, Caller, false)),
            Fp = normalize_fp32(maps:get(<<"login_key_fp">>, Caller, maps:get(login_key_fp, Caller, undefined))),
            LoginNs = maps:get(<<"login_ns">>, Caller, maps:get(login_ns, Caller, NowNs)),
            HwFlags = maps:get(<<"hw_flags">>, Caller, maps:get(hw_flags, Caller, 0)),
            Ctx = #{
                <<"principal_kind">> => Kind,
                <<"user_id">> => Uid,
                <<"user_name">> => UName,
                <<"user_email">> => UEmail,
                <<"via">> => Via,
                <<"grant">> => Grant,
                <<"expires_ns">> => ExpNs,
                <<"revoked">> => Revoked,
                <<"login_key_fp">> => Fp,
                <<"login_ns">> => LoginNs,
                <<"hw_flags">> => HwFlags
            },
            iolist_to_binary(json:encode(Ctx))
    end;
caller_to_principal(<<"user:", Uid/binary>>) ->
    caller_to_principal(#{principal_kind => user, user_id => Uid});
caller_to_principal(Bin) when is_binary(Bin) ->
    Bin.

normalize_principal_kind(0) -> <<"User">>;
normalize_principal_kind(user) -> <<"User">>;
normalize_principal_kind(<<"user">>) -> <<"User">>;
normalize_principal_kind(<<"User">>) -> <<"User">>;
normalize_principal_kind(1) -> <<"AgentSession">>;
normalize_principal_kind(agent_session) -> <<"AgentSession">>;
normalize_principal_kind(<<"agent_session">>) -> <<"AgentSession">>;
normalize_principal_kind(<<"AgentSession">>) -> <<"AgentSession">>;
normalize_principal_kind(2) -> <<"Machine">>;
normalize_principal_kind(machine) -> <<"Machine">>;
normalize_principal_kind(<<"machine">>) -> <<"Machine">>;
normalize_principal_kind(<<"Machine">>) -> <<"Machine">>.

normalize_via(List) when is_list(List) ->
    lists:map(
        fun(V) when is_map(V) ->
            #{
                <<"kind">> => normalize_principal_kind(maps:get(<<"kind">>, V, maps:get(kind, V, agent_session))),
                <<"id">> => wot_ref:to_bin(maps:get(<<"id">>, V, maps:get(id, V, <<>>)))
            };
           ({K, Id}) ->
            #{<<"kind">> => normalize_principal_kind(K), <<"id">> => wot_ref:to_bin(Id)}
        end,
        List
    ).

normalize_grant(G) when is_map(G) ->
    Repos = case maps:get(<<"repos">>, G, maps:get(repos, G, all)) of
        all -> <<"All">>;
        <<"all">> -> <<"All">>;
        <<"All">> -> <<"All">>;
        {allow, RList} when is_list(RList) -> #{<<"Allow">> => [wot_ref:to_bin(R) || R <- RList]};
        RList when is_list(RList) -> #{<<"Allow">> => [wot_ref:to_bin(R) || R <- RList]};
        #{<<"Allow">> := _} = M -> M
    end,
    Ro = [wot_ref:to_bin(P) || P <- maps:get(<<"ro_prefixes">>, G, maps:get(ro_prefixes, G,
        maps:get(<<"ro">>, G, maps:get(ro, G, [<<>>]))))],
    Rw = [wot_ref:to_bin(P) || P <- maps:get(<<"rw_prefixes">>, G, maps:get(rw_prefixes, G,
        maps:get(<<"rw">>, G, maps:get(rw, G, [<<>>]))))],
    Deny = [wot_ref:to_bin(P) || P <- maps:get(<<"deny_prefixes">>, G, maps:get(deny_prefixes, G,
        maps:get(<<"deny">>, G, maps:get(deny, G, []))))],
    AllowOwn = maps:get(<<"allow_owners_approval">>, G, maps:get(allow_owners_approval, G, true)),
    Base = #{
        <<"repos">> => Repos,
        <<"ro_prefixes">> => Ro,
        <<"rw_prefixes">> => Rw,
        <<"deny_prefixes">> => Deny,
        <<"allow_owners_approval">> => AllowOwn
    },
    case maps:get(<<"cli_allow">>, G, maps:get(cli_allow, G, undefined)) of
        undefined -> Base;
        null -> Base;
        all -> Base;
        CliList when is_list(CliList) -> Base#{<<"cli_allow">> => [wot_ref:to_bin(C) || C <- CliList]}
    end.

normalize_fp32(undefined) ->
    lists:duplicate(32, 0);
normalize_fp32(Bin) when is_binary(Bin), byte_size(Bin) =:= 32 ->
    binary_to_list(Bin);
normalize_fp32(List) when is_list(List), length(List) =:= 32 ->
    List;
normalize_fp32(_) ->
    lists:duplicate(32, 0).

%%--------------------------------------------------------------------
%% Engine dispatch helpers
%%--------------------------------------------------------------------

engine_api_call(Method, Caller, Args) ->
    Port = application:get_env(wot_core, engine_port, wot_engine_port),
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => Method,
        <<"caller_principal">> => caller_to_principal(Caller),
        <<"args">> => Args
    },
    case wot_port:call(Port, Req, <<>>, 30000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, <<>>, []} ->
            {ok, Data};
        {ok, #{<<"ok">> := true, <<"data">> := Data}, Payload, []} ->
            {ok, Data, Payload};
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _Payload, Extra} ->
            {ok, Data, Extra};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_err(Err)};
        {error, _} = Err ->
            Err
    end.

format_rev(RevId) ->
    wot_ref:format_blake3(wot_ref:parse_blake3(RevId)).

normalize_binary_keys(Map) ->
    maps:fold(
        fun(K, V, Acc) ->
            Acc#{wot_ref:to_bin(K) => V}
        end,
        #{},
        Map
    ).

map_err(#{<<"code">> := Code} = Err) ->
    {safe_error_code(Code), Err};
map_err(Other) ->
    Other.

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
safe_error_code(Other) when is_binary(Other) -> Other.
