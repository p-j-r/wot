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
%% OWNERS verification & repo policy (delegated to `wot_auth`)
%%--------------------------------------------------------------------

-spec check_owners(binary() | string(), [binary() | string()], map() | binary() | undefined, term()) ->
    {ok, map()} | {error, term()}.
check_owners(Repo, Paths, DiffRev, Caller) ->
    wot_auth:evaluate_change_owners(Repo, Paths, DiffRev, Caller).

-spec repo_protected_paths(binary() | string()) -> [binary()].
repo_protected_paths(Repo) ->
    wot_auth:repo_protected_paths(Repo).

-spec is_root_owner(binary() | string(), term()) -> boolean().
is_root_owner(Repo, Caller) ->
    wot_auth:is_root_owner(Repo, Caller).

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
%% Caller principal encoding & session helpers (delegated to `wot_auth`)
%%--------------------------------------------------------------------

-spec is_user_own_session(term()) -> boolean().
is_user_own_session(Caller) ->
    wot_auth:is_user_own_session(Caller).

-spec caller_user_id(term()) -> binary() | undefined.
caller_user_id(Caller) ->
    wot_auth:caller_user_id(Caller).

-spec caller_to_principal(term()) -> binary().
caller_to_principal(Caller) ->
    wot_auth:caller_to_principal(Caller).

%%--------------------------------------------------------------------
%% Engine dispatch helpers
%%--------------------------------------------------------------------

engine_api_call(Method, Caller, Args) ->
    Port = application:get_env(wot_core, engine_port, wot_engine_port),
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => Method,
        <<"caller_principal">> => wot_auth:caller_to_principal(Caller),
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
            {error, wot_frame:map_engine_error(Err)};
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
