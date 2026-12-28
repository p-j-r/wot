%%%-------------------------------------------------------------------
%%% @doc Phase 0B Common Test suite for `wot_grant`:
%%% - `map` and `impact` classified as non-mutating (`read_only` allowed)
%%% - `symbols_ingest` classified as mutating (`read_only` & empty-`rw` denied)
%%% - Filter-glob path validation and prefix authorization on `search`,
%%%   `symbols`, `map`, and `impact` (rejecting `..`, `\`, NUL, leading `/`,
%%%   sentinel segments, and denied/ungranted prefixes fail-closed).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_grant_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    suite/0,
    t_method_mutating_classification_and_read_only_grants/1,
    t_filter_globs_allowed_and_fail_closed/1,
    t_forge_issue_vs_discussion_scope_isolation_and_events/1
]).

suite() ->
    [{timetrap, {seconds, 30}}].

all() ->
    [
        t_method_mutating_classification_and_read_only_grants,
        t_filter_globs_allowed_and_fail_closed,
        t_forge_issue_vs_discussion_scope_isolation_and_events
    ].

t_method_mutating_classification_and_read_only_grants(_Config) ->
    %% Read-only methods
    ?assertEqual(false, wot_grant:is_mutating_method(<<"map">>)),
    ?assertEqual(false, wot_grant:is_mutating_method(map)),
    ?assertEqual(false, wot_grant:is_mutating_method("MAP")),
    ?assertEqual(false, wot_grant:is_mutating_method(<<"impact">>)),
    ?assertEqual(false, wot_grant:is_mutating_method(impact)),
    ?assertEqual(false, wot_grant:is_mutating_method("impact")),
    ?assertEqual(false, wot_grant:is_mutating_method(<<"search">>)),
    ?assertEqual(false, wot_grant:is_mutating_method(<<"symbols">>)),

    %% Mutating ingestion, check, and git_export methods; non-mutating events_since
    ?assertEqual(false, wot_grant:is_mutating_method(<<"events_since">>)),
    ?assertEqual(false, wot_grant:is_mutating_method(events_since)),
    ?assertEqual(false, wot_grant:is_mutating_method(<<"batch_read">>)),
    ?assertEqual(true, wot_grant:is_mutating_method(<<"check">>)),
    ?assertEqual(true, wot_grant:is_mutating_method(check)),
    ?assertEqual(true, wot_grant:is_mutating_method(<<"git_export">>)),
    ?assertEqual(true, wot_grant:is_mutating_method(git_export)),
    ?assertEqual(true, wot_grant:is_mutating_method(<<"symbols_ingest">>)),
    ?assertEqual(true, wot_grant:is_mutating_method(symbols_ingest)),
    ?assertEqual(true, wot_grant:is_mutating_method("symbols_ingest")),

    %% `read_only` profile token allows `map`, `impact`, and `events_since`, blocks `symbols_ingest`, `check`, and `git_export`
    {ok, RoGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => read_only,
        ro => [<<"crates">>],
        rw => []
    }),
    ?assertEqual(ok, wot_grant:check_call(RoGrant, <<"map">>, #{<<"repo">> => <<"wot">>})),
    ?assertEqual(ok, wot_grant:check_call(RoGrant, <<"impact">>, #{<<"repo">> => <<"wot">>})),
    ?assertEqual(ok, wot_grant:check_call(RoGrant, <<"events_since">>, #{<<"repo">> => <<"wot">>, <<"after_seq">> => 0})),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(RoGrant, <<"check">>, #{<<"repo">> => <<"wot">>, <<"change_id">> => <<"c1">>})),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(RoGrant, <<"git_export">>, #{<<"repo">> => <<"wot">>, <<"target">> => <<"/tmp/r">>})),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(RoGrant, <<"symbols_ingest">>, #{<<"repo">> => <<"wot">>})
    ),

    %% `default` profile with empty `rw` still blocks `symbols_ingest`
    {ok, EmptyRwGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => default,
        ro => [<<"crates">>],
        rw => []
    }),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(EmptyRwGrant, <<"symbols_ingest">>, #{<<"repo">> => <<"wot">>})
    ),

    %% `default` profile with scoped `rw` permits `symbols_ingest` in scope, blocks protected paths
    {ok, RwGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => default,
        ro => [<<"crates">>],
        rw => [<<"crates">>]
    }),
    ?assertEqual(ok, wot_grant:check_call(RwGrant, <<"symbols_ingest">>, #{<<"repo">> => <<"wot">>})),
    ?assertEqual(
        ok,
        wot_grant:check_call(RwGrant, <<"symbols_ingest">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"crates/wot_core/src/lib.rs">>]
        })
    ),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(RwGrant, <<"symbols_ingest">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"crates/OWNERS">>]
        })
    ),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(RwGrant, <<"symbols_ingest">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"apps/wot_api/src/wot_api_srv.erl">>]
        })
    ),
    ok.

t_filter_globs_allowed_and_fail_closed(_Config) ->
    {ok, ScopedGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => read_only,
        ro => [<<"crates/wot_core">>, <<"docs">>],
        deny => [<<"crates/secret">>, <<"docs/private">>]
    }),

    FilterMethods = [<<"search">>, <<"symbols">>, <<"map">>, <<"impact">>],

    %% 1. Valid filter globs covering or above readable prefixes succeed
    AllowedGlobs = [
        <<"*.rs">>,
        <<"**/*.rs">>,
        <<"crates/*/src/*.rs">>,
        <<"crates/wot_*/src/*.rs">>,
        <<"crates/wot_core/**/*.rs">>,
        <<"crates/{wot_core,wot_vcs}/src/*.rs">>,
        <<"docs/*.md">>,
        <<"docs/[a-z]*.md">>,
        <<"docs/?.md">>
    ],
    lists:foreach(
        fun(Method) ->
            lists:foreach(
                fun(Glob) ->
                    ?assertEqual(
                        ok,
                        wot_grant:check_call(ScopedGrant, Method, #{
                            <<"repo">> => <<"wot">>,
                            <<"paths">> => [Glob]
                        })
                    )
                end,
                AllowedGlobs
            )
        end,
        FilterMethods
    ),

    %% 2. Filter globs targeting denied or outside-grant literal prefixes fail closed with `grant_denied`
    DeniedGlobs = [
        <<"crates/secret/*.rs">>,
        <<"crates/secret/**/*.rs">>,
        <<"docs/private/*.md">>,
        <<"apps/*/src/*.erl">>,
        <<"native/wot_engine/*.rs">>
    ],
    lists:foreach(
        fun(Method) ->
            lists:foreach(
                fun(Glob) ->
                    ?assertEqual(
                        {error, grant_denied},
                        wot_grant:check_call(ScopedGrant, Method, #{
                            <<"repo">> => <<"wot">>,
                            <<"paths">> => [Glob]
                        })
                    )
                end,
                DeniedGlobs
            )
        end,
        FilterMethods
    ),

    %% 3. Root wildcard fails closed when `ReadSet` is empty or completely covered by `Deny`
    {ok, AllDeniedGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => read_only,
        ro => [<<"crates/secret">>],
        deny => [<<"crates/secret">>]
    }),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(AllDeniedGrant, <<"search">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"*.rs">>]
        })
    ),

    {ok, RootDeniedGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        profile => read_only,
        ro => [<<>>],
        deny => [<<>>]
    }),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(RootDeniedGrant, <<"map">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"*.rs">>]
        })
    ),

    %% 4. Malicious / malformed globs (`..`, `\`, NUL, leading `/`, trailing `/`, `.git`, `.wot-ws`) fail closed with `path_invalid`
    InvalidGlobs = [
        <<"../secret/*.rs">>,
        <<"crates/../secret/*.rs">>,
        <<"crates/*/../../etc/passwd">>,
        <<"crates/{..,wot_core}/*.rs">>,
        <<"crates\\*\\src\\*.rs">>,
        <<"crates\\wot_core\\lib.rs">>,
        <<"crates/", 0, "/*.rs">>,
        <<"crates/wot_core/lib", 0, ".rs">>,
        <<"/crates/*/src/*.rs">>,
        <<"/*.rs">>,
        <<"crates/*/src/">>,
        <<"crates//*.rs">>,
        <<"./crates/*.rs">>,
        <<"crates/./*.rs">>,
        <<".git/*">>,
        <<"crates/.git~1/*.rs">>,
        <<"crates/.wot-ws/*.rs">>,
        <<"C:/*.rs">>
    ],
    lists:foreach(
        fun(Method) ->
            lists:foreach(
                fun(BadPath) ->
                    ?assertEqual(
                        {error, path_invalid},
                        wot_grant:check_call(ScopedGrant, Method, #{
                            <<"repo">> => <<"wot">>,
                            <<"paths">> => [BadPath]
                        })
                    )
                end,
                InvalidGlobs
            )
        end,
        FilterMethods
    ),

    %% 5. Exact non-glob paths still use strict `prefixes_cover` (parent `<<"crates">>` is NOT covered by `<<"crates/wot_core">>`)
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(ScopedGrant, <<"search">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"crates">>]
        })
    ),
    ?assertEqual(
        ok,
        wot_grant:check_call(ScopedGrant, <<"search">>, #{
            <<"repo">> => <<"wot">>,
            <<"paths">> => [<<"crates/wot_core/src/lib.rs">>]
        })
    ),

    %% 6. Non-filter-glob methods (`read`, `stat`, `commit`) do NOT treat `*` as a wildcard prefix grant
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(ScopedGrant, <<"read">>, #{
            <<"repo">> => <<"wot">>,
            <<"path">> => <<"crates/*/src/lib.rs">>
        })
    ),
    ?assertEqual(
        {error, grant_denied},
        wot_grant:check_call(ScopedGrant, <<"stat">>, #{
            <<"repo">> => <<"wot">>,
            <<"path">> => <<"*.rs">>
        })
    ),
    ok.

t_forge_issue_vs_discussion_scope_isolation_and_events(_Config) ->
    {ok, DiscOnlyGrant} = wot_grant:parse(#{
        repos => [<<"wot">>],
        ro => [<<>>],
        rw => [<<>>],
        cli_allow => [<<"discussion:read">>, <<"discussion:create">>, <<"discussion:comment">>]
    }),
    %% Discussion-scoped operations succeed
    ?assertEqual(ok, wot_grant:check_call(DiscOnlyGrant, <<"thread_create">>, #{
        <<"repo">> => <<"wot">>, <<"kind">> => <<"discussion">>, <<"title">> => <<"RFC">>
    })),
    ?assertEqual(ok, wot_grant:check_call(DiscOnlyGrant, <<"thread_list">>, #{
        <<"repo">> => <<"wot">>, <<"kind">> => <<"discussion">>
    })),
    ?assertEqual(ok, wot_grant:check_call(DiscOnlyGrant, <<"thread_get">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"discussion">>
    })),
    ?assertEqual(ok, wot_grant:check_call(DiscOnlyGrant, <<"thread_post_create">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"discussion">>, <<"body">> => <<"reply">>
    })),
    ?assertEqual(ok, wot_grant:check_call(DiscOnlyGrant, <<"thread_edit">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"discussion">>, <<"title">> => <<"RFC v2">>
    })),

    %% Discussion scopes MUST NOT grant access to issues or unfiltered mixed thread operations
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_create">>, #{
        <<"repo">> => <<"wot">>, <<"title">> => <<"Default is issue">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_create">>, #{
        <<"repo">> => <<"wot">>, <<"kind">> => <<"issue">>, <<"title">> => <<"Explicit issue">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_list">>, #{
        <<"repo">> => <<"wot">>, <<"kind">> => <<"issue">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_list">>, #{
        <<"repo">> => <<"wot">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_get">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"issue">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_get">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_post_create">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"issue">>, <<"body">> => <<"no">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_edit">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"issue">>, <<"title">> => <<"no">>
    })),
    ?assertEqual({error, grant_denied}, wot_grant:check_call(DiscOnlyGrant, <<"thread_edit">>, #{
        <<"repo">> => <<"wot">>, <<"num">> => 1, <<"kind">> => <<"discussion">>, <<"labels">> => [<<"p0">>]
    })),

    %% Canonical 19 domain SSE events (no duplicates, no stale legacy names)
    Supported = wot_events:supported_events(),
    ?assertEqual(19, length(Supported)),
    ?assertEqual(19, length(lists:usort(Supported))),
    ?assert(lists:member(discussion_updated, Supported)),
    ?assert(lists:member(purge_epoch_advanced, Supported)),
    lists:foreach(
        fun(Stale) -> ?assertNot(lists:member(Stale, Supported)) end,
        [main_advanced, change_updated, check_finished, workspace_conflict, review_comment, handoff]
    ),
    ok.
