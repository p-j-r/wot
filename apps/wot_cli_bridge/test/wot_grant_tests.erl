%%%-------------------------------------------------------------------
%%% @doc EUnit runner for `wot_grant_SUITE` Phase 0B grant & glob tests.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_grant_tests).

-include_lib("eunit/include/eunit.hrl").

mutating_classification_and_read_only_grants_test() ->
    ok = wot_grant_SUITE:t_method_mutating_classification_and_read_only_grants([]).

filter_globs_allowed_and_fail_closed_test() ->
    ok = wot_grant_SUITE:t_filter_globs_allowed_and_fail_closed([]).

forge_issue_vs_discussion_scope_isolation_and_events_test() ->
    ok = wot_grant_SUITE:t_forge_issue_vs_discussion_scope_isolation_and_events([]).

wot_events_exec_action_via_wot_place_test() ->
    StartedHere = case whereis(wot_place) of
        undefined ->
            {ok, _} = wot_place:start_link(#{}),
            true;
        _ ->
            false
    end,
    try
        ok = wot_place:register_machine(#{
            machine_id => <<"m-eunit-exec">>,
            capabilities => [<<"host">>, <<"sign_results">>],
            revoked => false
        }),
        ?assertEqual(
            {error, not_implemented},
            wot_events:exec_action(<<"cbor-action">>, <<"blake3:", (binary:copy(<<"0">>, 64))/binary>>, 5)
        ),
        ok = wot_place:register_machine(#{
            machine_id => <<"m-eunit-exec">>,
            capabilities => [<<"host">>, <<"sign_results">>],
            revoked => false,
            exec_fun => fun(ActionCbor, _InputRoot, _TimeoutS) -> {ok, <<"signed:", ActionCbor/binary>>} end
        }),
        ?assertEqual(
            {ok, <<"signed:cbor-action">>},
            wot_place:exec_action(<<"m-eunit-exec">>, <<"cbor-action">>, <<"root">>, 5)
        )
    after
        case StartedHere of
            true ->
                try gen_server:stop(wot_place, normal, 5000)
                catch _:_ -> ok
                end;
            false ->
                ok
        end
    end.
