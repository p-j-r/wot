%%%-------------------------------------------------------------------
%%% @doc OTP application callback for `wot_core`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_app).
-behaviour(application).

-export([start/2, stop/1, load_wotd_defaults/0]).

-spec start(application:start_type(), term()) -> {ok, pid()} | {error, term()}.
start(_StartType, _StartArgs) ->
    ok = load_wotd_defaults(),
    wot_sup:start_link().

-spec stop(term()) -> ok.
stop(_State) ->
    ok.

-spec load_wotd_defaults() -> ok.
load_wotd_defaults() ->
    Cfg = wot_port:read_wotd_config(),
    Refs = maps:get(<<"refs">>, Cfg, #{}),
    Cache = maps:get(<<"cache">>, Cfg, #{}),
    Store = maps:get(<<"store">>, Cfg, #{}),
    Landing = maps:get(<<"landing">>, Cfg, #{}),
    GitBridge = maps:get(<<"git_bridge">>, Cfg, #{}),
    Login = maps:get(<<"login">>, Cfg, #{}),
    Defaults = [
        {shard_count, maps:get(<<"shard_count">>, Refs, 64)},
        {ref_idle_ttl_ms, maps:get(<<"ref_idle_ttl_ms">>, Refs, 60000)},
        {group_commit_window_ms, maps:get(<<"group_commit_window_ms">>, Refs, 2)},
        {derive_fence_timeout_ms, maps:get(<<"derive_fence_timeout_ms">>, Cache, 250)},
        {min_gc_age_secs, maps:get(<<"min_gc_age_secs">>, Store, 900)},
        {open_change_rev_cap, maps:get(<<"open_change_rev_cap">>, Store, 100)},
        {default_mode, maps:get(<<"default_mode">>, Landing, <<"train">>)},
        {train_collect_ms, maps:get(<<"train_collect_ms">>, Landing, 500)},
        {max_batch_size, maps:get(<<"max_batch_size">>, Landing, 16)},
        {max_parallel_batches, maps:get(<<"max_parallel_batches">>, Landing, 4)},
        {full_every_landings, maps:get(<<"full_every_landings">>, Landing, 50)},
        {max_consecutive_red_batches, maps:get(<<"max_consecutive_red_batches">>, Landing, 3)},
        {radar_window_secs, maps:get(<<"radar_window_secs">>, Landing, 3600)},
        {default_push_policy, maps:get(<<"default_push_policy">>, GitBridge, <<"protected_main">>)},
        {hardware_key_for_owner_actions, maps:get(<<"hardware_key_for_owner_actions">>, Login, false)},
        {hardware_login_fresh_secs, maps:get(<<"hardware_login_fresh_secs">>, Login, 900)}
    ],
    lists:foreach(
        fun({Key, Val}) ->
            case application:get_env(wot_core, Key) of
                undefined -> application:set_env(wot_core, Key, Val);
                {ok, undefined} -> application:set_env(wot_core, Key, Val);
                {ok, _Existing} -> ok
            end
        end,
        Defaults
    ),
    ok.
