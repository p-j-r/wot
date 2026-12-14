%%%-------------------------------------------------------------------
%%% @doc OTP application callback for `wot_cli_bridge`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_cli_bridge_app).
-behaviour(application).

-export([start/2, stop/1]).

-spec start(application:start_type(), term()) -> {ok, pid()} | {error, term()}.
start(_StartType, _StartArgs) ->
    wot_cli_bridge_sup:start_link().

-spec stop(term()) -> ok.
stop(_State) ->
    ok.
