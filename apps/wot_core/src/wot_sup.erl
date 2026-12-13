%%%-------------------------------------------------------------------
%%% @doc Top-level supervisor for `wot_core`.
%%%
%%% Starts `wot_engine_port` and `wot_git_port` when `data_dir` is writable or
%%% configured, then `wot_ref_sup`, `wot_ref_reg`, the 64 `wot_ref_writer`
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
        Mode ->
            DataDir = case maps:get(data_dir, Opts, undefined) of
                undefined -> wot_port:resolve_data_dir();
                D -> D
            end,
            ExplicitlyConfigured = case application:get_env(wot_core, data_dir) of
                {ok, EnvDir} when EnvDir =/= undefined -> true;
                _ -> maps:is_key(data_dir, Opts)
            end,
            ShouldStart = (Mode =:= true) orelse ExplicitlyConfigured orelse is_dir_creatable_writable(DataDir),
            case ShouldStart of
                false ->
                    [];
                true ->
                    EngineBin = wot_port:engine_bin(),
                    GitBin = wot_port:git_bin(),
                    EngineSpec = case filelib:is_file(EngineBin) of
                        true ->
                            [#{
                                id => wot_engine_port,
                                start => {wot_port, start_engine, [#{name => wot_engine_port, data_dir => DataDir, engine_bin => EngineBin}]},
                                restart => permanent,
                                shutdown => 5000,
                                type => worker,
                                modules => [wot_port]
                            }];
                        false ->
                            []
                    end,
                    GitSpec = case filelib:is_file(GitBin) of
                        true ->
                            GitDir = filename:join(DataDir, "git_store"),
                            [#{
                                id => wot_git_port,
                                start => {wot_port, start_git, [#{name => wot_git_port, git_data_dir => GitDir, git_bin => GitBin}]},
                                restart => permanent,
                                shutdown => 5000,
                                type => worker,
                                modules => [wot_port]
                            }];
                        false ->
                            []
                    end,
                    EngineSpec ++ GitSpec
            end
    end.

is_dir_creatable_writable(Dir) ->
    case filelib:is_dir(Dir) of
        true ->
            can_write_probe(Dir);
        false ->
            case nearest_existing_parent(Dir) of
                undefined -> false;
                Parent -> can_write_probe(Parent)
            end
    end.

nearest_existing_parent("/") ->
    case filelib:is_dir("/") of
        true -> "/";
        false -> undefined
    end;
nearest_existing_parent(Path) ->
    Parent = filename:dirname(Path),
    if
        Parent =:= Path -> undefined;
        true ->
            case filelib:is_dir(Parent) of
                true -> Parent;
                false -> nearest_existing_parent(Parent)
            end
    end.

can_write_probe(Dir) ->
    Probe = filename:join(Dir, ".wot_write_probe_" ++ integer_to_list(erlang:unique_integer([positive]))),
    case file:write_file(Probe, <<>>) of
        ok ->
            _ = file:delete(Probe),
            true;
        {error, _} ->
            false
    end.
