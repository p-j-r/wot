%%%-------------------------------------------------------------------
%%% @doc EUnit runner for `wot_api_phase0b_SUITE` Phase 0B API server tests.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_api_phase0b_tests).

-include_lib("eunit/include/eunit.hrl").

phase0b_api_srv_test_() ->
    {inorder, [
        {timeout, 60, fun() ->
            ok = wot_api_phase0b_SUITE:run_standalone_testcase(
                t_maybe_derive_fence_main_tip_and_zero_seq
            )
        end},
        {timeout, 60, fun() ->
            ok = wot_api_phase0b_SUITE:run_standalone_testcase(
                t_read_sock_concurrent_while_engine_port_stalled_and_fallback
            )
        end},
        {timeout, 60, fun() ->
            ok = wot_api_phase0b_SUITE:run_standalone_testcase(
                t_phase1_methods_routing_globs_and_acl_narrowing
            )
        end},
        {timeout, 60, fun() ->
            ok = wot_api_phase0b_SUITE:run_standalone_testcase(
                t_impact_live_radar_fusion_dedup_and_acl_grant_filtering
            )
        end},
        {timeout, 60, fun() ->
            ok = wot_api_phase0b_SUITE:run_standalone_testcase(
                t_auth_me_session_context_and_large_stream_port_and_api_srv
            )
        end}
    ]}.
