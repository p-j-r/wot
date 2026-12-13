%%%-------------------------------------------------------------------
%%% @doc Dynamic supervisor (`simple_one_for_one`) for on-demand `wot_ref`
%%% processes. Children are `temporary` so idle exits reclaim all heap.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ref_sup).
-behaviour(supervisor).

-export([start_link/0, start_ref/2, start_ref/3, init/1]).

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

-spec start_ref(binary(), binary()) -> {ok, pid()} | {error, term()}.
start_ref(Repo, RefName) ->
    start_ref(Repo, RefName, #{}).

-spec start_ref(binary(), binary(), map()) -> {ok, pid()} | {error, term()}.
start_ref(Repo, RefName, Opts) when is_binary(Repo), is_binary(RefName), is_map(Opts) ->
    supervisor:start_child(?MODULE, [Repo, RefName, Opts]).

init([]) ->
    SupFlags = #{
        strategy => simple_one_for_one,
        intensity => 20,
        period => 10
    },
    ChildSpec = #{
        id => wot_ref,
        start => {wot_ref, start_link, []},
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [wot_ref]
    },
    {ok, {SupFlags, [ChildSpec]}}.
