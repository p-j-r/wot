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
