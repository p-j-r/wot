%%%-------------------------------------------------------------------
%%% @doc Top-level supervisor for `wot_cli_bridge` (`wot_events`).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_cli_bridge_sup).
-behaviour(supervisor).

-export([start_link/0, init/1]).

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

-spec init([]) -> {ok, {supervisor:sup_flags(), [supervisor:child_spec()]}}.
init([]) ->
    SupFlags = #{
        strategy => one_for_one,
        intensity => 5,
        period => 10
    },
    Children = [
        #{
            id => wot_events,
            start => {wot_events, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_events]
        }
    ],
    {ok, {SupFlags, Children}}.
