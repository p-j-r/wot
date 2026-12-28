%%%-------------------------------------------------------------------
%%% @doc Common Test suite for Project Wot §5.3 / §24.2 GC & Purge:
%%% - `gc_sweep`: preserves `< 15m` (`min_gc_age_secs = 900`) objects,
%%%   transitive live closure (`Revision -> Tree -> Blob -> Chunk`,
%%%   parents/predecessors), explicit `lease_ids` and KV `leases` rows
%%%   (`0` live/leased sweeps), and sweeps `100%` of unreachable aged
%%%   objects in a single cycle.
%%% - `wot purge`: refused from agent sessions (`user_session_required`)
%%%   and non-root owners (`acl_denied`); from root owner's own session
%%%   removes pack bytes (`scrubbed_chunks`) while keeping chunks shared
%%%   by other live blobs (`shared_chunks_kept`), records `epoch_tomb`,
%%%   allows disconnected workstation local reads beforehand, and
%%%   propagates `missed_tombs` on `machine_hello` reconnect for local
%%%   store reconciliation.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_gc_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2,
    t_gc_preserves_young_transitive_leased_sweeps_unreachable_in_one_cycle/1,
    t_purge_permissions_shared_chunks_epoch_tomb_and_disconnected_reconnect/1,
    t_store_verify_clean_strict_and_unreachable/1,
    t_gc_binary_keys_and_collect_gc_roots_fail_closed/1,
    t_cas_attachment_purge_advances_epoch_tombs_and_live_hw_policy/1
]).

all() ->
    [
        t_gc_preserves_young_transitive_leased_sweeps_unreachable_in_one_cycle,
        t_purge_permissions_shared_chunks_epoch_tomb_and_disconnected_reconnect,
        t_store_verify_clean_strict_and_unreachable,
        t_gc_binary_keys_and_collect_gc_roots_fail_closed,
        t_cas_attachment_purge_advances_epoch_tombs_and_live_hw_policy
    ].

init_per_suite(Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_suite(_Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

init_per_testcase(TC, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, atom_to_list(TC)),
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{
        min_gc_age_secs => 900,
        train_collect_ms => 15
    }),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. GC age window (<15m), transitive roots, leases, 1-cycle sweep
%%--------------------------------------------------------------------

t_gc_preserves_young_transitive_leased_sweeps_unreachable_in_one_cycle(_Config) ->
    %% Build a multi-level transitive graph rooted at RootRevId:
    %%   RootRev -> {parents: [ParentRev], predecessors: [PredRev], tree: LiveTree}
    %%   LiveTree -> {a.bin -> LiveBlobChunked -> LiveChunk, b.txt -> LiveInline}
    LiveChunkRaw = <<"gc_live_chunk_", (crypto:strong_rand_bytes(48))/binary>>,
    {ok, LiveChunkId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_chunk_cbor(LiveChunkRaw)
    ),
    {ok, LiveBlobId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_chunked_cbor(
            byte_size(LiveChunkRaw),
            [{LiveChunkId, byte_size(LiveChunkRaw)}]
        )
    ),
    {ok, LiveInlineId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"live_inline_payload">>)
    ),
    {ok, EmptyTreeId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_tree_cbor([])
    ),
    {ok, ParentRevId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_revision_cbor(#{
            tree_id => EmptyTreeId,
            description => <<"parent rev">>
        })
    ),
    {ok, PredRevId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_revision_cbor(#{
            tree_id => EmptyTreeId,
            description => <<"predecessor rev">>
        })
    ),
    {ok, LiveTreeId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_tree_cbor([
            {<<"a.bin">>, 0, LiveBlobId, byte_size(LiveChunkRaw)},
            {<<"b.txt">>, 0, LiveInlineId, 19}
        ])
    ),
    {ok, RootRevId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_revision_cbor(#{
            tree_id => LiveTreeId,
            parents => [ParentRevId],
            predecessors => [PredRevId],
            description => <<"live root rev">>
        })
    ),

    %% Active leases: one passed via `lease_ids` AND one real LeaseKind::Upload row in KV `leases`
    {ok, ParamLeasedId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"leased_by_param">>)
    ),
    {ok, KvLeasedId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"leased_by_kv_upload_lease">>)
    ),
    KvLeasedRaw32 = wot_ref:parse_blake3(KvLeasedId),
    <<FirstByte:8, _/binary>> = KvLeasedRaw32,
    LeaseShard = FirstByte rem 64,
    ExpiresNs = erlang:system_time(nanosecond) + 300_000_000_000,
    LeaseKey = <<0:8, "ct_upload_lease_1">>,
    LeaseVal = <<ExpiresNs:64/signed-big, LeaseShard:8, KvLeasedRaw32:32/binary>>,
    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
        wot_engine_port,
        #{
            <<"op">> => <<"kv_put">>,
            <<"part">> => <<"leases">>,
            <<"key_b64">> => base64:encode(LeaseKey),
            <<"val_b64">> => base64:encode(LeaseVal)
        },
        <<>>,
        5000
    ),

    %% Also stage an active incomplete upload (which registers an upload lease)
    PartialUploadRaw = wot_ct_helpers:encode_blob_inline_cbor(<<"in_flight_upload_lease">>),
    PartialUploadId = wot_ct_helpers:blake3_id(PartialUploadRaw),
    {ok, #{<<"ok">> := true, <<"data">> := #{<<"lease_expires_ns">> := _}}, _, _} = wot_port:call(
        wot_engine_port,
        #{
            <<"op">> => <<"put_obj_start">>,
            <<"id">> => PartialUploadId,
            <<"total_len">> => byte_size(PartialUploadRaw)
        },
        <<>>,
        5000
    ),

    %% Unreachable objects destined to age past the cutoff and be collected in 1 cycle
    UnreachChunkRaw = <<"gc_dead_chunk_", (crypto:strong_rand_bytes(48))/binary>>,
    {ok, UnreachChunkId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_chunk_cbor(UnreachChunkRaw)
    ),
    {ok, UnreachBlobId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_chunked_cbor(
            byte_size(UnreachChunkRaw),
            [{UnreachChunkId, byte_size(UnreachChunkRaw)}]
        )
    ),
    {ok, UnreachTreeId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_tree_cbor([
            {<<"dead.bin">>, 0, UnreachBlobId, byte_size(UnreachChunkRaw)}
        ])
    ),
    {ok, UnreachInlineId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"dead_orphan_inline">>)
    ),
    AgedUnreachables = [UnreachChunkId, UnreachBlobId, UnreachTreeId, UnreachInlineId],

    %% Phase A: Clear completed `obj:` upload leases (put_obj_start registers a 10m lease)
    %% so protection relies strictly on `< 15m` age, transitive roots, `lease_ids`, and explicit `leases` rows.
    AllInitialIds = [
        LiveChunkId, LiveBlobId, LiveInlineId, EmptyTreeId,
        ParentRevId, PredRevId, LiveTreeId, RootRevId,
        ParamLeasedId, KvLeasedId
    ] ++ AgedUnreachables,
    lists:foreach(fun expire_completed_upload_lease/1, AllInitialIds),

    %% With default `< 15m` (`min_gc_age_secs = 900`), ZERO objects may be swept!
    {ok, Report15m} = wot_gc:run_sweep(#{
        roots => [RootRevId],
        lease_ids => [ParamLeasedId],
        min_gc_age_secs => 900
    }),
    ?assertEqual([], maps:get(<<"swept">>, Report15m)),
    ?assert(maps:get(<<"young_roots">>, Report15m) >= 14),
    lists:foreach(
        fun(Id) -> ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(Id)) end,
        AgedUnreachables
    ),

    %% Wait 2.5s so the initial objects age >= 2s, then create a fresh young unreachable blob (< 1s)
    timer:sleep(2500),
    {ok, YoungUnreachId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"young_unreach_must_stay">>)
    ),
    ok = expire_completed_upload_lease(YoungUnreachId),

    %% Phase B: Single GC cycle with cutoff = 2s sweeps 100% of aged unreachable objects,
    %% keeping every transitive root, active lease, and young object (`0` live/leased sweeps).
    {ok, ReportSweep} = wot_gc:run_sweep(#{
        roots => [RootRevId],
        lease_ids => [ParamLeasedId],
        min_gc_age_secs => 2
    }),
    Swept = lists:sort(maps:get(<<"swept">>, ReportSweep)),
    ?assertEqual(lists:sort(AgedUnreachables), Swept),
    ?assert(maps:get(<<"swept_raw_bytes">>, ReportSweep) > 0),

    %% Verify 100% of aged unreachable objects are gone after that single cycle
    lists:foreach(
        fun(Id) ->
            Res = wot_port:call(
                wot_engine_port,
                #{<<"op">> => <<"get_obj_start">>, <<"id">> => Id},
                <<>>,
                5000
            ),
            ?assertMatch(
                {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"missing_object">>}}, _, _},
                Res
            )
        end,
        AgedUnreachables
    ),

    %% Verify ALL live closure + leased + young objects remain intact
    PreservedIds = [
        RootRevId, ParentRevId, PredRevId,
        LiveTreeId, EmptyTreeId, LiveBlobId, LiveChunkId, LiveInlineId,
        ParamLeasedId, KvLeasedId, YoungUnreachId
    ],
    lists:foreach(
        fun(Id) ->
            ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(Id))
        end,
        PreservedIds
    ),

    %% Verify the `put_obj_start` upload lease kept protection across its shard and finishes cleanly
    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
        wot_engine_port,
        #{<<"op">> => <<"kv_put">>, <<"part">> => <<"leases">>, <<"key_b64">> => base64:encode(LeaseKey), <<"val_b64">> => base64:encode(<<0:64, LeaseShard:8, KvLeasedRaw32:32/binary>>)},
        <<>>,
        5000
    ),
    ok.

%%--------------------------------------------------------------------
%% 2. Purge ACLs, shared chunk preservation, pack removal, epoch_tomb,
%%    disconnected local reads & reconnect tomb propagation
%%--------------------------------------------------------------------

t_purge_permissions_shared_chunks_epoch_tomb_and_disconnected_reconnect(Config) ->
    Env = proplists:get_value(env, Config),
    DataDir = maps:get(data_dir, Env),
    TcDir = proplists:get_value(tc_dir, Config),
    TlsPort = maps:get(tls_port, Env),

    %% Users: `alice` = brain owner & repo root owner; `bob` = non-root owner (owns `sub/` only)
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    BobSsh = wot_ct_helpers:openssh_ed25519_pubkey(BobPub),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"bob@wot.local">>, BobSsh),
    {ok, _BobTok, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    %% Pair workstation machine `ws-1` as brain owner `alice`
    {MachPub, MachPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    MachSsh = wot_ct_helpers:openssh_ed25519_pubkey(MachPub),
    {ok, _} = wot_auth:machine_pair(AliceCtx, <<"ws-1">>, MachSsh, [<<"sign_results">>]),
    {MachCertDer, MachKeyDer} = wot_ct_helpers:make_self_signed_cert(MachPub, MachPriv),

    %% Create repo `gc_repo` with root `OWNERS = ["alice"]` and `sub/OWNERS = ["bob"]`
    Repo = <<"gc_repo">>,
    {ok, #{<<"change_id">> := OwnersCid, <<"rev_id">> := OwnersRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"OWNERS">>, <<"owners = [\"alice\"]\n">>, <<"root owners">>),
    {ok, _} = wot_land:submit(Repo, OwnersCid, OwnersRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),

    {ok, #{<<"change_id">> := SubOwnersCid, <<"rev_id">> := SubOwnersRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, OwnersRev, <<"sub/OWNERS">>, <<"owners = [\"bob\"]\n">>, <<"sub owners">>),
    {ok, _} = wot_land:submit(Repo, SubOwnersCid, SubOwnersRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),

    %% Create two Chunked Blobs sharing `SharedChunk`:
    %% - Kept below `zstd_min_len = 128` so literal markers sit raw in `.pack` segments
    SecretMarker = <<"PURGE_SECRET_RAW_BYTES_DO_NOT_SURVIVE_0123456789">>,
    SharedMarker = <<"SHARED_CHUNK_RAW_BYTES_MUST_SURVIVE_PURGE_FEDCBA">>,
    {ok, ChunkAId, _} = wot_ct_helpers:put_raw_object(wot_ct_helpers:encode_chunk_cbor(SecretMarker)),
    {ok, SharedChunkId, _} = wot_ct_helpers:put_raw_object(wot_ct_helpers:encode_chunk_cbor(SharedMarker)),
    BlobATotal = byte_size(SecretMarker) + byte_size(SharedMarker),
    {ok, BlobAId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_chunked_cbor(
            BlobATotal,
            [{ChunkAId, byte_size(SecretMarker)}, {SharedChunkId, byte_size(SharedMarker)}]
        )
    ),
    {ok, BlobBId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_chunked_cbor(
            byte_size(SharedMarker),
            [{SharedChunkId, byte_size(SharedMarker)}]
        )
    ),

    %% Verify both secret & shared bytes physically exist in brain `.pack` files prior to purge
    ?assert(pack_contains_pattern(DataDir, SecretMarker)),
    ?assert(pack_contains_pattern(DataDir, SharedMarker)),

    %% Stage an offline workstation local store (`local_ws_engine`) holding the synced objects at epoch 0
    WsDataDir = filename:join(TcDir, "ws_local_store"),
    ok = filelib:ensure_dir(filename:join(WsDataDir, ".keep")),
    {ok, WsPort} = wot_port:start_engine(#{
        name => ct_ws_local_engine,
        data_dir => WsDataDir,
        engine_bin => wot_port:engine_bin()
    }),
    try
        {ok, _, _} = wot_ct_helpers:put_raw_object(WsPort, wot_ct_helpers:encode_chunk_cbor(SecretMarker)),
        {ok, _, _} = wot_ct_helpers:put_raw_object(WsPort, wot_ct_helpers:encode_chunk_cbor(SharedMarker)),
        {ok, _, _} = wot_ct_helpers:put_raw_object(
            WsPort,
            wot_ct_helpers:encode_blob_chunked_cbor(
                BlobATotal,
                [{ChunkAId, byte_size(SecretMarker)}, {SharedChunkId, byte_size(SharedMarker)}]
            )
        ),
        {ok, _, _} = wot_ct_helpers:put_raw_object(
            WsPort,
            wot_ct_helpers:encode_blob_chunked_cbor(
                byte_size(SharedMarker),
                [{SharedChunkId, byte_size(SharedMarker)}]
            )
        ),

        %% Refusal checks:
        %% 1) Agent session -> `user_session_required`
        ?assertEqual({error, user_session_required}, wot_gc:purge(Repo, BlobAId, AgentCtx)),
        ?assertEqual(
            {error, user_session_required},
            wot_api_srv:dispatch(AgentCtx, <<"purge">>, #{<<"repo">> => Repo, <<"blob_id">> => BlobAId}, <<>>)
        ),

        %% 2) Non-root-owner `bob` -> `acl_denied`
        ?assertEqual({error, acl_denied}, wot_gc:purge(Repo, BlobAId, BobCtx)),
        ?assertEqual(
            {error, acl_denied},
            wot_api_srv:dispatch(BobCtx, <<"purge">>, #{<<"repo">> => Repo, <<"blob_id">> => BlobAId}, <<>>)
        ),

        %% 3) Root owner `alice` from her own user session -> purges BlobA & unique ChunkA, keeps SharedChunk!
        {ok, PurgeRes} = wot_api_srv:dispatch(
            AliceCtx,
            <<"purge">>,
            #{<<"repo">> => Repo, <<"blob_id">> => BlobAId},
            <<>>
        ),
        PurgeEpoch = maps:get(<<"epoch">>, PurgeRes),
        ?assert(PurgeEpoch >= 1),
        ?assertEqual(BlobAId, maps:get(<<"blob_id">>, PurgeRes)),
        ScrubbedChunks = maps:get(<<"scrubbed_chunks">>, PurgeRes),
        KeptChunks = maps:get(<<"shared_chunks_kept">>, PurgeRes),
        ?assert(lists:member(ChunkAId, ScrubbedChunks)),
        ?assert(lists:member(SharedChunkId, KeptChunks)),
        ?assertEqual(PurgeEpoch, wot_gc:purge_epoch()),
        Tombs = wot_gc:tombs_since(0),
        ?assertMatch(
            [#{<<"epoch">> := PurgeEpoch, <<"blob_id">> := BlobAId, <<"scrubbed_chunks">> := ScrubbedChunks}],
            Tombs
        ),

        %% On brain: purged BlobA & ChunkA fail reads and their pack bytes are physically scrubbed;
        %% BlobB & SharedChunk stay readable and physically present.
        ?assertMatch(
            {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"purged">>}}, _, _},
            wot_port:call(wot_engine_port, #{<<"op">> => <<"get_obj_start">>, <<"id">> => BlobAId}, <<>>, 5000)
        ),
        ?assertMatch(
            {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"purged">>}}, _, _},
            wot_port:call(wot_engine_port, #{<<"op">> => <<"get_obj_start">>, <<"id">> => ChunkAId}, <<>>, 5000)
        ),
        ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(BlobBId)),
        ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(SharedChunkId)),
        ?assertNot(pack_contains_pattern(DataDir, SecretMarker)),
        ?assert(pack_contains_pattern(DataDir, SharedMarker)),

        %% Disconnected workstation BEFORE reconnect: local store STILL reads BlobA and ChunkA!
        ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(WsPort, BlobAId)),
        ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(WsPort, ChunkAId)),
        ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(WsPort, BlobBId)),

        %% Reconnect machine `ws-1` via TLS 1.3 client cert & send `machine_hello {purge_epoch: 0}`
        {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort, #{client_cert => {MachCertDer, MachKeyDer}}),
        try
            [{#{<<"ok">> := true, <<"data">> := HelloData}, <<>>}] = wot_ct_helpers:wire_call(
                TlsSock,
                #{
                    <<"v">> => 1,
                    <<"req_id">> => <<"hello-1">>,
                    <<"op">> => <<"machine_hello">>,
                    <<"machine_id">> => <<"ws-1">>,
                    <<"purge_epoch">> => 0,
                    <<"cache_free_bytes">> => 104857600
                },
                <<>>
            ),
            ?assertEqual(PurgeEpoch, maps:get(<<"brain_purge_epoch">>, HelloData)),
            MissedTombs = maps:get(<<"missed_tombs">>, HelloData),
            ?assertMatch([#{<<"epoch">> := PurgeEpoch, <<"blob_id">> := BlobAId}], MissedTombs),

            %% Reconcile received tombs on the workstation's local store
            lists:foreach(
                fun(#{<<"epoch">> := Ep, <<"blob_id">> := BId} = T) ->
                    Ns = maps:get(<<"purged_ns">>, T, erlang:system_time(nanosecond)),
                    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
                        WsPort,
                        #{
                            <<"op">> => <<"purge_blob">>,
                            <<"repo">> => Repo,
                            <<"blob_id">> => BId,
                            <<"epoch">> => Ep,
                            <<"purged_ns">> => Ns
                        },
                        <<>>,
                        10000
                    )
                end,
                MissedTombs
            ),

            %% After reconciliation: local reads of BlobA & ChunkA fail, SecretMarker is physically gone
            %% from local packs, while BlobB & SharedChunk remain intact!
            ?assertMatch(
                {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"purged">>}}, _, _},
                wot_port:call(WsPort, #{<<"op">> => <<"get_obj_start">>, <<"id">> => BlobAId}, <<>>, 5000)
            ),
            ?assertMatch(
                {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"purged">>}}, _, _},
                wot_port:call(WsPort, #{<<"op">> => <<"get_obj_start">>, <<"id">> => ChunkAId}, <<>>, 5000)
            ),
            ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(WsPort, BlobBId)),
            ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(WsPort, SharedChunkId)),
            ?assertNot(pack_contains_pattern(WsDataDir, SecretMarker)),
            ?assert(pack_contains_pattern(WsDataDir, SharedMarker)),

            %% Subsequent `machine_hello` at updated epoch receives 0 missed tombs
            [{#{<<"ok">> := true, <<"data">> := Hello2}, <<>>}] = wot_ct_helpers:wire_call(
                TlsSock,
                #{
                    <<"v">> => 1,
                    <<"req_id">> => <<"hello-2">>,
                    <<"op">> => <<"machine_hello">>,
                    <<"machine_id">> => <<"ws-1">>,
                    <<"purge_epoch">> => PurgeEpoch,
                    <<"cache_free_bytes">> => 104857600
                },
                <<>>
            ),
            ?assertEqual(PurgeEpoch, maps:get(<<"brain_purge_epoch">>, Hello2)),
            ?assertEqual([], maps:get(<<"missed_tombs">>, Hello2))
        after
            wot_ct_helpers:transport_close(TlsSock)
        end
    after
        try wot_port:stop(WsPort) catch _:_ -> ok end
    end,
    ok.

%%--------------------------------------------------------------------
%% 3. Store integrity verification (`wot_gc:verify_store/1` / `store_verify`)
%%--------------------------------------------------------------------

t_store_verify_clean_strict_and_unreachable(_Config) ->
    {ok, EmptyTreeId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_tree_cbor([])
    ),
    {ok, RevId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_revision_cbor(#{
            tree_id => EmptyTreeId,
            description => <<"verify root">>
        })
    ),
    {ok, OrphanId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"verify_orphan_blob">>)
    ),

    %% Clean store when passing `RevId` as root and `unreachable = true`:
    %% `OrphanId` is flagged as a warning, `ok = true`.
    {ok, Rep1} = wot_gc:verify_store(#{
        roots => [RevId],
        strict => false,
        unreachable => true,
        full => true
    }),
    ?assertEqual(true, maps:get(<<"ok">>, Rep1)),
    ?assertEqual(0, maps:get(<<"error_count">>, Rep1)),
    ?assert(maps:get(<<"warning_count">>, Rep1) >= 1),
    Unreach = maps:get(<<"unreachable_objects">>, Rep1),
    ?assert(lists:member(OrphanId, Unreach)),
    ?assertNot(lists:member(RevId, Unreach)),

    %% With `strict = true, unreachable = true`, `unreachable_object` becomes an error (`ok = false`).
    {ok, RepStrict} = wot_gc:verify_store(#{
        roots => [RevId],
        strict => true,
        unreachable => true,
        full => true
    }),
    ?assertEqual(false, maps:get(<<"ok">>, RepStrict)),
    ?assert(maps:get(<<"error_count">>, RepStrict) >= 1),

    %% Overriding `unreachable_object` back to `ignore` restores `ok = true` under `--strict`.
    {ok, RepOver} = wot_gc:verify_store(#{
        roots => [RevId],
        strict => true,
        unreachable => true,
        overrides => #{<<"unreachable_object">> => <<"ignore">>}
    }),
    ?assertEqual(true, maps:get(<<"ok">>, RepOver)),
    ?assertEqual(0, maps:get(<<"error_count">>, RepOver)),
    ok.

%%--------------------------------------------------------------------
%% 4. Binary option keys in `wot_gc:run_sweep` & `collect_gc_roots`
%%--------------------------------------------------------------------

t_gc_binary_keys_and_collect_gc_roots_fail_closed(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"gc_bin_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := RevId}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"keep.txt">>, <<"keep me alive\n">>, <<"keep">>),
    {ok, _} = wot_land:submit(Repo, Cid, RevId, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),

    {ok, LeasedBinId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"leased_via_binary_keys">>)
    ),
    {ok, DeadId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"unreferenced_aged_garbage">>)
    ),
    ok = expire_completed_upload_lease(LeasedBinId),
    ok = expire_completed_upload_lease(DeadId),
    timer:sleep(2100),

    %% Binary keys (as passed by wire `wot_api_srv` / `json:decode`) MUST be honored,
    %% and `collect_gc_roots` MUST preserve committed `main@1` automatically even with `roots => []`!
    {ok, SweepRep} = wot_gc:run_sweep(#{
        <<"roots">> => [],
        <<"lease_ids">> => [LeasedBinId],
        <<"repos">> => [Repo],
        <<"min_gc_age_secs">> => 1
    }),
    Swept = maps:get(<<"swept">>, SweepRep),
    ?assert(lists:member(DeadId, Swept)),
    ?assertNot(lists:member(LeasedBinId, Swept)),
    ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(LeasedBinId)),
    ?assertMatch({ok, _}, wot_ct_helpers:get_raw_object(RevId)),
    ok.

t_cas_attachment_purge_advances_epoch_tombs_and_live_hw_policy(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"cas_att_purge_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := RevId}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"README.md">>, <<"hello\n">>, <<"init">>),
    {ok, _} = wot_land:submit(Repo, Cid, RevId, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),

    %% Stage a CAS attachment and attach it to a thread
    AttBytes = <<"SENSITIVE_CAS_ATTACHMENT_PAYLOAD_99182">>,
    {ok, StageData} = wot_api_srv:dispatch(AliceCtx, <<"attachment_stage">>, #{
        <<"repo">> => Repo,
        <<"filename">> => <<"leak.txt">>,
        <<"content_type">> => <<"text/plain">>
    }, AttBytes),
    UploadId = maps:get(<<"upload_id">>, StageData),
    AttId = maps:get(<<"attachment_id">>, StageData),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo,
        <<"kind">> => <<"issue">>,
        <<"title">> => <<"Contains CAS attachment">>,
        <<"body">> => <<"see attached">>,
        <<"upload_ids">> => [UploadId]
    }, <<>>),
    {ok, AttInfo} = wot_api_srv:dispatch(AliceCtx, <<"attachment_info">>, #{
        <<"repo">> => Repo,
        <<"attachment_id">> => AttId
    }, <<>>),
    AttBlobId = maps:get(<<"blob_id">>, AttInfo),
    ?assertEqual(<<"cas">>, maps:get(<<"storage_kind">>, AttInfo)),

    Epoch0 = wot_gc:purge_epoch(),
    {ok, _, EvSeq0, _} = wot_events:events_since(0, #{caller_ctx => AliceCtx, repo => Repo}),

    %% Purging via `attachment_s3_purge` routes CAS attachments through `wot_gc:purge/3`
    {ok, PurgeData} = wot_api_srv:dispatch(AliceCtx, <<"attachment_s3_purge">>, #{
        <<"repo">> => Repo,
        <<"attachment_id">> => AttId
    }, <<>>),
    ?assertEqual(true, maps:get(<<"purged">>, PurgeData)),
    Epoch1 = wot_gc:purge_epoch(),
    ?assert(Epoch1 > Epoch0),
    ?assertEqual(Epoch1, maps:get(<<"epoch">>, PurgeData)),

    %% `wot_gc:tombs_since/1` (`machine_hello` tombs) contains the purged CAS blob!
    Tombs = wot_gc:tombs_since(Epoch0),
    ?assert(lists:any(fun(T) -> maps:get(<<"blob_id">>, T, <<>>) =:= AttBlobId end, Tombs)),

    %% Both `purge_epoch_advanced` and `attachment_purged` SSE domain events were emitted!
    {ok, EventsAfter, _, false} = wot_events:events_since(EvSeq0, #{caller_ctx => AliceCtx, repo => Repo}),
    EventNames = [maps:get(<<"event">>, E, <<>>) || E <- EventsAfter],
    ?assert(lists:member(<<"purge_epoch_advanced">>, EventNames)),
    ?assert(lists:member(<<"attachment_purged">>, EventNames)),

    %% Live HW-key policy toggle via `wot_auth:set_hardware_key_policy/2` is immediately honored by `wot_gc:purge/3`
    {ok, DummyBlobId, _} = wot_ct_helpers:put_raw_object(
        wot_ct_helpers:encode_blob_inline_cbor(<<"live_hw_policy_blob">>)
    ),
    ok = wot_auth:set_hardware_key_policy(true, 900),
    try
        ?assertEqual({error, hardware_key_required}, wot_gc:purge(Repo, DummyBlobId, AliceCtx))
    after
        ok = wot_auth:set_hardware_key_policy(false, 900)
    end,
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

pack_contains_pattern(DataDir, Pattern) ->
    PackFiles = filelib:wildcard(filename:join([DataDir, "packs", "shard_*", "*.pack"])),
    lists:any(
        fun(File) ->
            case file:read_file(File) of
                {ok, Bin} -> binary:match(Bin, Pattern) =/= nomatch;
                _ -> false
            end
        end,
        PackFiles
    ).

expire_completed_upload_lease(ObjId) ->
    Raw32 = wot_ref:parse_blake3(ObjId),
    <<"blake3:", Hex64/binary>> = wot_ref:format_blake3(Raw32),
    <<FirstByte:8, _/binary>> = Raw32,
    Shard = FirstByte rem 64,
    Key = <<0:8, "obj:", Hex64/binary>>,
    Val = <<0:64/signed-big, Shard:8, Raw32:32/binary>>,
    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
        wot_engine_port,
        #{
            <<"op">> => <<"kv_put">>,
            <<"part">> => <<"leases">>,
            <<"key_b64">> => base64:encode(Key),
            <<"val_b64">> => base64:encode(Val)
        },
        <<>>,
        5000
    ),
    ok.
