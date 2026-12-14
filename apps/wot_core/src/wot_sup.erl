%%%-------------------------------------------------------------------
%%% @doc Top-level supervisor for `wot_core`.
%%%
%%% Starts the single authoritative `wot_engine_port` when `start_ports` is
%%% enabled (failing closed if `data_dir` is unwritable or `wot-engine` is
%%% missing), then `wot_ref_sup`, `wot_ref_reg`, the 64 `wot_ref_writer`
%%% shard flush workers, `wot_derive`, `wot_gc`, `wot_radar`, `wot_place`,
%%% and `wot_land`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_sup).
-behaviour(supervisor).

-export([start_link/0, start_link/1, init/1]).

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link(#{}).

-spec start_link(map()) -> {ok, pid()} | {error, term()}.
start_link(Opts) when is_map(Opts) ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, Opts).

init(Opts) ->
    SupFlags = #{
        strategy => one_for_one,
        intensity => 10,
        period => 10
    },
    PortChildren = maybe_port_children(Opts),
    ShardCount = application:get_env(wot_core, shard_count, 64),
    WriterChildren = [
        #{
            id => {wot_ref_writer, Shard},
            start => {wot_ref_writer, start_link, [Shard]},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_ref_writer]
        }
        || Shard <- lists:seq(0, ShardCount - 1)
    ],
    CoreChildren = [
        #{
            id => wot_ref_sup,
            start => {wot_ref_sup, start_link, []},
            restart => permanent,
            shutdown => infinity,
            type => supervisor,
            modules => [wot_ref_sup]
        },
        #{
            id => wot_ref_reg,
            start => {wot_ref_reg, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_ref_reg]
        }
    ] ++ WriterChildren ++ [
        #{
            id => wot_derive,
            start => {wot_derive, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_derive]
        },
        #{
            id => wot_gc,
            start => {wot_gc, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_gc]
        },
        #{
            id => wot_radar,
            start => {wot_radar, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_radar]
        },
        #{
            id => wot_place,
            start => {wot_place, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_place]
        },
        #{
            id => wot_land,
            start => {wot_land, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [wot_land]
        }
    ],
    {ok, {SupFlags, PortChildren ++ CoreChildren}}.

maybe_port_children(Opts) ->
    case application:get_env(wot_core, start_ports, auto) of
        false ->
            [];
        _Mode ->
            DataDir = case maps:get(data_dir, Opts, undefined) of
                undefined -> wot_port:resolve_data_dir();
                D -> D
            end,
            EngineBin = wot_port:engine_bin(),
            Arg0 = #{
                name => wot_engine_port,
                data_dir => DataDir,
                engine_bin => EngineBin
            },
            Arg1 = case maps:find(config_path, Opts) of
                {ok, CP} -> Arg0#{config_path => CP};
                error -> Arg0
            end,
            Arg2 = case maps:find(acls_path, Opts) of
                {ok, AP} -> Arg1#{acls_path => AP};
                error -> Arg1
            end,
            %% Fail closed: never silently drop `wot_engine_port` if `data_dir` is
            %% unwritable or `wot-engine` is missing (`wot_port:start_engine/1`
            %% verifies writability and binary presence, failing supervisor startup).
            [#{
                id => wot_engine_port,
                start => {wot_port, start_engine, [Arg2]},
                restart => permanent,
                shutdown => 5000,
                type => worker,
                modules => [wot_port]
            }]
    end.
