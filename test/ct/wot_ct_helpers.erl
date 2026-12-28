%%%-------------------------------------------------------------------
%%% @doc Shared test helpers for Project Wot Common Test suites:
%%% - Isolated temp app startup/teardown (`priv_dir` + short `/tmp/*.sock`)
%%% - Pure-Erlang BLAKE3 + Bao (`chunk_log = 6`, 64 KiB) encoder & verifier
%%% - RFC 8949 deterministic CBOR builders (`Blob`, `Chunk`, `Tree`, `Revision`)
%%% - Ed25519 + `sk-ssh-ed25519@openssh.com` SSHSIG (`wot-login-v1`) fixtures
%%% - TLS 1.3 and Unix domain socket §2.2 framed clients
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ct_helpers).

-export([
    start_isolated_env/1,
    start_isolated_env/2,
    stop_isolated_env/1,
    stop_lingering_apps/0,
    short_unix_socket_path/1,
    %% BLAKE3 & Bao (chunk_log = 6, 64 KiB)
    blake3_hash/1,
    blake3_id/1,
    bao_encode_chunks/1,
    bao_verify_chunks/3,
    encode_bao_packet/4,
    decode_bao_packet/1,
    %% Wot objects & staging
    encode_chunk_cbor/1,
    encode_blob_inline_cbor/1,
    encode_blob_chunked_cbor/2,
    encode_tree_cbor/1,
    encode_revision_cbor/1,
    put_raw_object/1,
    put_raw_object/2,
    get_raw_object/1,
    get_raw_object/2,
    %% Auth & SSHSIG
    gen_ed25519_keypair/0,
    openssh_ed25519_pubkey/1,
    gen_sk_ed25519_keypair/1,
    sign_sk_sshsig/7,
    sign_ed25519_sshsig/4,
    login_user_ed25519/3,
    login_user_sk/7,
    make_self_signed_cert/2,
    %% Wire transport (TLS 1.3 & Unix socket)
    tls_connect/1,
    tls_connect/2,
    unix_connect/1,
    transport_close/1,
    wire_call/3,
    wire_call_stream/3,
    %% VCS / sync helpers
    commit_file/7,
    wait_until/2,
    uuid_v4_str/0,
    uuid_v4_bytes/0
]).

-define(MAX_CONTROL_FRAME, 4194304).
-define(MAX_STREAM_CHUNK, 1048576).
-define(BAO_GROUP_BYTES, 65536).

-define(B3_IV0, 16#6A09E667).
-define(B3_IV1, 16#BB67AE85).
-define(B3_IV2, 16#3C6EF372).
-define(B3_IV3, 16#A54FF53A).
-define(B3_IV4, 16#510E527F).
-define(B3_IV5, 16#9B05688C).
-define(B3_IV6, 16#1F83D9AB).
-define(B3_IV7, 16#5BE0CD19).

-define(FLAG_CHUNK_START, 1).
-define(FLAG_CHUNK_END, 2).
-define(FLAG_PARENT, 4).
-define(FLAG_ROOT, 8).

%%--------------------------------------------------------------------
%% Isolated Application Lifecycle
%%--------------------------------------------------------------------

start_isolated_env(PrivDir) ->
    start_isolated_env(PrivDir, #{}).

start_isolated_env(PrivDir, Opts) when is_map(Opts) ->
    stop_lingering_apps(),
    ok = ensure_dir(PrivDir),
    DataDir = maps:get(data_dir, Opts, filename:join(PrivDir, "data")),
    AuditDir = maps:get(audit_dir, Opts, filename:join(PrivDir, "audit")),
    AclsPath = maps:get(acls_path, Opts, filename:join(PrivDir, "acls.toml")),
    TokensPath = maps:get(tokens_file, Opts, filename:join(PrivDir, "tokens")),
    WotdPath = maps:get(config_path, Opts, filename:join(PrivDir, "wotd.toml")),
    BrainKeyPath = maps:get(brain_key_path, Opts, filename:join(PrivDir, "brain.key")),
    SockPath = maps:get(api_socket_path, Opts, short_unix_socket_path("wot_api")),
    ok = ensure_dir(DataDir),
    ok = ensure_dir(AuditDir),
    ok = filelib:ensure_dir(BrainKeyPath),

    case maps:get(acls_toml, Opts, undefined) of
        undefined ->
            case filelib:is_file(AclsPath) of
                true -> ok;
                false -> ok = file:write_file(AclsPath, <<"[groups]\n">>)
            end;
        AclsContent ->
            ok = file:write_file(AclsPath, AclsContent)
    end,

    case maps:get(tokens_content, Opts, undefined) of
        undefined ->
            case filelib:is_file(TokensPath) of
                true -> ok;
                false -> ok = file:write_file(TokensPath, <<>>)
            end;
        TokContent ->
            ok = file:write_file(TokensPath, TokContent)
    end,

    case maps:get(wotd_toml, Opts, undefined) of
        undefined ->
            case filelib:is_file(WotdPath) of
                true -> ok;
                false ->
                    DefaultToml = io_lib:format(
                        "[server]\ndata_dir = '~s'\naudit_dir = '~s'\ntokens_file = '~s'\n",
                        [DataDir, AuditDir, TokensPath]
                    ),
                    ok = file:write_file(WotdPath, iolist_to_binary(DefaultToml))
            end;
        WotdContent ->
            ok = file:write_file(WotdPath, WotdContent)
    end,

    _ = application:load(wot_core),
    _ = application:load(wot_cli_bridge),
    _ = application:load(wot_api),
    StartPorts = maps:get(start_ports, Opts, true),
    StartApi = maps:get(start_api, Opts, true),
    CoreEnv = [
        {data_dir, DataDir},
        {acls_path, AclsPath},
        {config_path, WotdPath},
        {start_ports, StartPorts},
        {shard_count, maps:get(shard_count, Opts, 64)},
        {ref_idle_ttl_ms, maps:get(ref_idle_ttl_ms, Opts, 60000)},
        {group_commit_window_ms, maps:get(group_commit_window_ms, Opts, 2)},
        {derive_fence_timeout_ms, maps:get(derive_fence_timeout_ms, Opts, 250)},
        {min_gc_age_secs, maps:get(min_gc_age_secs, Opts, 900)},
        {train_collect_ms, maps:get(train_collect_ms, Opts, 50)},
        {max_batch_size, maps:get(max_batch_size, Opts, 16)},
        {max_parallel_batches, maps:get(max_parallel_batches, Opts, 4)},
        {max_consecutive_red_batches, maps:get(max_consecutive_red_batches, Opts, 3)},
        {hardware_key_for_owner_actions, maps:get(hardware_key_for_owner_actions, Opts, false)},
        {hardware_login_fresh_secs, maps:get(hardware_login_fresh_secs, Opts, 900)},
        {trusted_bundle_brains, maps:get(trusted_bundle_brains, Opts, [])},
        {allow_ephemeral_audit, maps:get(allow_ephemeral_audit, Opts, true)}
    ],
    lists:foreach(fun({K, V}) -> application:set_env(wot_core, K, V) end, CoreEnv),

    ApiEnv = [
        {audit_dir, AuditDir},
        {acls_path, AclsPath},
        {config_path, WotdPath},
        {tokens_file, TokensPath},
        {api_socket_path, SockPath},
        {tls_port, maps:get(tls_port, Opts, 0)},
        {enable_tls, maps:get(enable_tls, Opts, true)},
        {enable_unix, maps:get(enable_unix, Opts, os:type() =/= {win32, nt})},
        {brain_ed25519_key_path, BrainKeyPath},
        {force_new_cert, true},
        {hardware_key_for_owner_actions, maps:get(hardware_key_for_owner_actions, Opts, false)},
        {hardware_login_fresh_secs, maps:get(hardware_login_fresh_secs, Opts, 900)},
        {trusted_bundle_brains, maps:get(trusted_bundle_brains, Opts, [])},
        {allow_ephemeral_audit, maps:get(allow_ephemeral_audit, Opts, true)}
    ],
    lists:foreach(fun({K, V}) -> application:set_env(wot_api, K, V) end, ApiEnv),

    {ok, _} = application:ensure_all_started(telemetry),
    {ok, _} = application:ensure_all_started(tomerl),
    {ok, _} = application:ensure_all_started(ssl),
    {ok, _} = application:ensure_all_started(wot_core),
    case StartApi of
        true ->
            {ok, _} = application:ensure_all_started(wot_cli_bridge),
            {ok, _} = application:ensure_all_started(wot_api);
        false ->
            ok
    end,
    #{
        priv_dir => PrivDir,
        data_dir => DataDir,
        audit_dir => AuditDir,
        acls_path => AclsPath,
        tokens_file => TokensPath,
        config_path => WotdPath,
        brain_key_path => BrainKeyPath,
        socket_path => case StartApi of true -> wot_api_sup:get_socket_path(); false -> unicode:characters_to_binary(SockPath) end,
        tls_port => case StartApi of true -> wot_api_sup:get_port(); false -> 0 end
    }.

stop_isolated_env(Env) ->
    SockPath = case maps:get(socket_path, Env, <<>>) of
        B when is_binary(B) -> unicode:characters_to_list(B);
        L when is_list(L) -> L
    end,
    stop_lingering_apps(),
    case SockPath of
        "" -> ok;
        P -> _ = file:delete(P), ok
    end,
    clear_app_env(wot_api),
    clear_app_env(wot_core),
    ok.

stop_lingering_apps() ->
    _ = application:stop(wot_api),
    _ = application:stop(wot_cli_bridge),
    _ = application:stop(wot_core),
    _ = call_stop(wot_events),
    _ = call_stop(wot_api_srv),
    _ = call_stop(wot_auth),
    _ = call_stop(wot_audit),
    lists:foreach(
        fun(Name) ->
            case whereis(Name) of
                Pid when is_pid(Pid) ->
                    try gen_server:stop(Pid, normal, 5000)
                    catch _:_ -> ok
                    end;
                undefined ->
                    ok
            end
        end,
        [wot_place, wot_radar, wot_gc, wot_land, wot_derive, wot_engine_port]
    ),
    ok.

call_stop(Mod) ->
    try Mod:stop()
    catch _:_ -> ok
    end.

clear_app_env(App) ->
    lists:foreach(
        fun({K, _}) ->
            case K of
                included_applications -> ok;
                _ -> application:unset_env(App, K)
            end
        end,
        application:get_all_env(App)
    ).

short_unix_socket_path(Prefix) ->
    U = integer_to_list(erlang:unique_integer([positive])),
    Base = case os:type() of
        {win32, nt} ->
            Tmp = lists:foldl(
                fun(Var, Acc) ->
                    case Acc of
                        undefined ->
                            case os:getenv(Var) of
                                false -> undefined;
                                "" -> undefined;
                                T -> T
                            end;
                        _ ->
                            Acc
                    end
                end,
                undefined,
                ["TMPDIR", "TEMP", "TMP"]
            ),
            case Tmp of
                undefined -> ".";
                V -> V
            end;
        _ ->
            "/tmp"
    end,
    filename:join(Base, Prefix ++ "_" ++ os:getpid() ++ "_" ++ U ++ ".sock").

ensure_dir(Dir) ->
    filelib:ensure_dir(filename:join(Dir, ".keep")).

%%--------------------------------------------------------------------
%% Pure-Erlang BLAKE3 & Bao-Tree (`chunk_log = 6`, 64 KiB)
%%--------------------------------------------------------------------

-spec blake3_hash(binary()) -> binary().
blake3_hash(Bin) when is_binary(Bin) ->
    case byte_size(Bin) =< 1024 of
        true ->
            chunk_cv(Bin, 0, ?FLAG_ROOT);
        false ->
            CVs = split_1k_chunks(Bin, 0, []),
            reduce_root_cvs(CVs)
    end.

-spec blake3_id(binary()) -> binary().
blake3_id(Bin) when is_binary(Bin) ->
    wot_ref:format_blake3(blake3_hash(Bin)).

-spec bao_encode_chunks(binary()) -> {binary(), binary(), [binary()]}.
bao_encode_chunks(Bin) when is_binary(Bin) ->
    case byte_size(Bin) =< ?BAO_GROUP_BYTES of
        true ->
            Root = blake3_hash(Bin),
            Packet = encode_bao_packet(0, 0, <<>>, Bin),
            {Root, wot_ref:format_blake3(Root), [Packet]};
        false ->
            Groups = split_groups(Bin),
            GroupCvs = [group_cv(G, Idx * 64) || {Idx, G} <- lists:zip(lists:seq(0, length(Groups) - 1), Groups)],
            {Root, Proofs} = build_tree_and_proofs(GroupCvs),
            Packets = [
                encode_bao_packet(1, Idx, Proof, G)
                || {Idx, G, Proof} <- lists:zip3(lists:seq(0, length(Groups) - 1), Groups, Proofs)
            ],
            {Root, wot_ref:format_blake3(Root), Packets}
    end.

-spec bao_verify_chunks(binary(), non_neg_integer(), [binary()]) ->
    {ok, binary()} | {error, {corrupt_chunk, non_neg_integer()} | term()}.
bao_verify_chunks(Root32, TotalSize, Packets) when byte_size(Root32) =:= 32 ->
    case TotalSize =< ?BAO_GROUP_BYTES of
        true ->
            case Packets of
                [Pkt] ->
                    {0, 0, <<>>, Data} = decode_bao_packet(Pkt),
                    case byte_size(Data) =:= TotalSize andalso blake3_hash(Data) =:= Root32 of
                        true -> {ok, Data};
                        false -> {error, {corrupt_chunk, 0}}
                    end;
                _ ->
                    {error, truncated_stream}
            end;
        false ->
            GroupLens = group_lengths(TotalSize),
            verify_group_packets(Packets, GroupLens, 0, Root32, [])
    end.

verify_group_packets([], [], _Idx, _Root32, Acc) ->
    {ok, iolist_to_binary(lists:reverse(Acc))};
verify_group_packets([], _RemLens, _Idx, _Root32, _Acc) ->
    {error, truncated_stream};
verify_group_packets([Pkt | Rest], [ExpLen | RemLens], Idx, Root32, Acc) ->
    try decode_bao_packet(Pkt) of
        {1, Idx, Proof, Data} when byte_size(Data) =:= ExpLen, (byte_size(Proof) rem 64) =:= 0 ->
            GroupCv = group_cv(Data, Idx * 64),
            case verify_group_proof(Proof, GroupCv, Root32) of
                true -> verify_group_packets(Rest, RemLens, Idx + 1, Root32, [Data | Acc]);
                false -> {error, {corrupt_chunk, Idx}}
            end;
        _ ->
            {error, {corrupt_chunk, Idx}}
    catch
        _:_ ->
            {error, {corrupt_chunk, Idx}}
    end.

verify_group_proof(<<>>, TargetCv, ExpectedCv) ->
    TargetCv =:= ExpectedCv;
verify_group_proof(<<_/binary>> = Proof, TargetCv, ExpectedCv) ->
    verify_proof_pairs(Proof, true, TargetCv, ExpectedCv).

verify_proof_pairs(<<L:32/binary, R:32/binary>>, IsRoot, TargetCv, ExpectedCv) ->
    Flags = case IsRoot of true -> ?FLAG_ROOT; false -> 0 end,
    (parent_cv(L, R, Flags) =:= ExpectedCv) andalso ((L =:= TargetCv) orelse (R =:= TargetCv));
verify_proof_pairs(<<L:32/binary, R:32/binary, Rest/binary>>, IsRoot, TargetCv, ExpectedCv) ->
    Flags = case IsRoot of true -> ?FLAG_ROOT; false -> 0 end,
    case parent_cv(L, R, Flags) =:= ExpectedCv of
        false -> false;
        true ->
            verify_proof_pairs(Rest, false, TargetCv, L) orelse
                verify_proof_pairs(Rest, false, TargetCv, R)
    end;
verify_proof_pairs(_, _, _, _) ->
    false.

encode_bao_packet(Flag, ChunkIdx, Proof, Data) ->
    ProofLen = byte_size(Proof),
    <<Flag:8, ChunkIdx:64/big, ProofLen:32/big, Proof/binary, Data/binary>>.

decode_bao_packet(<<Flag:8, ChunkIdx:64/big, ProofLen:32/big, Proof:ProofLen/binary, Data/binary>>) ->
    {Flag, ChunkIdx, Proof, Data}.

split_groups(<<>>) -> [];
split_groups(Bin) when byte_size(Bin) =< ?BAO_GROUP_BYTES -> [Bin];
split_groups(<<G:?BAO_GROUP_BYTES/binary, Rest/binary>>) -> [G | split_groups(Rest)].

group_lengths(Total) when Total =< ?BAO_GROUP_BYTES -> [Total];
group_lengths(Total) -> [?BAO_GROUP_BYTES | group_lengths(Total - ?BAO_GROUP_BYTES)].

group_cv(GroupData, StartChunkCounter) ->
    CVs = split_1k_chunks(GroupData, StartChunkCounter, []),
    reduce_nonroot_cvs(CVs).

split_1k_chunks(<<>>, 0, []) ->
    [chunk_cv(<<>>, 0, 0)];
split_1k_chunks(<<>>, _Counter, Acc) ->
    lists:reverse(Acc);
split_1k_chunks(Bin, Counter, Acc) when byte_size(Bin) =< 1024 ->
    lists:reverse([chunk_cv(Bin, Counter, 0) | Acc]);
split_1k_chunks(<<Chunk:1024/binary, Rest/binary>>, Counter, Acc) ->
    split_1k_chunks(Rest, Counter + 1, [chunk_cv(Chunk, Counter, 0) | Acc]).

reduce_root_cvs([Single]) ->
    Single;
reduce_root_cvs(CVs) ->
    {Left, Right} = split_left_pow2(CVs),
    LCv = reduce_nonroot_cvs(Left),
    RCv = reduce_nonroot_cvs(Right),
    parent_cv(LCv, RCv, ?FLAG_ROOT).

reduce_nonroot_cvs([Single]) ->
    Single;
reduce_nonroot_cvs(CVs) ->
    {Left, Right} = split_left_pow2(CVs),
    LCv = reduce_nonroot_cvs(Left),
    RCv = reduce_nonroot_cvs(Right),
    parent_cv(LCv, RCv, 0).

build_tree_and_proofs(GroupCvs) ->
    {Root, ProofLists} = build_node_proofs(GroupCvs, true),
    {Root, [iolist_to_binary(P) || P <- ProofLists]}.

build_node_proofs([Single], _IsRoot) ->
    {Single, [[]]};
build_node_proofs(Cvs, IsRoot) ->
    {Left, Right} = split_left_pow2(Cvs),
    {LCv, LProofs} = build_node_proofs(Left, false),
    {RCv, RProofs} = build_node_proofs(Right, false),
    Flags = case IsRoot of true -> ?FLAG_ROOT; false -> 0 end,
    Pair = <<LCv:32/binary, RCv:32/binary>>,
    MyCv = parent_cv(LCv, RCv, Flags),
    AllProofs = [[Pair | P] || P <- LProofs] ++ [[Pair | P] || P <- RProofs],
    {MyCv, AllProofs}.

split_left_pow2(List) ->
    N = length(List),
    LeftLen = largest_pow2_lt(N, 1),
    lists:split(LeftLen, List).

largest_pow2_lt(N, P) when P * 2 < N ->
    largest_pow2_lt(N, P * 2);
largest_pow2_lt(_N, P) ->
    P.

parent_cv(LCv, RCv, ExtraFlags) ->
    Block = <<LCv:32/binary, RCv:32/binary>>,
    IV = {?B3_IV0, ?B3_IV1, ?B3_IV2, ?B3_IV3, ?B3_IV4, ?B3_IV5, ?B3_IV6, ?B3_IV7},
    compress_32(IV, Block, 0, 64, ?FLAG_PARENT bor ExtraFlags).

chunk_cv(<<>>, Counter, ExtraFlags) ->
    IV = {?B3_IV0, ?B3_IV1, ?B3_IV2, ?B3_IV3, ?B3_IV4, ?B3_IV5, ?B3_IV6, ?B3_IV7},
    ZeroBlock = <<0:512>>,
    compress_32(IV, ZeroBlock, Counter, 0, ?FLAG_CHUNK_START bor ?FLAG_CHUNK_END bor ExtraFlags);
chunk_cv(Chunk, Counter, ExtraFlags) ->
    IV = {?B3_IV0, ?B3_IV1, ?B3_IV2, ?B3_IV3, ?B3_IV4, ?B3_IV5, ?B3_IV6, ?B3_IV7},
    chunk_blocks(Chunk, IV, Counter, 0, ExtraFlags).

chunk_blocks(<<Block:64/binary>>, CV, Counter, BlockIdx, ExtraFlags) ->
    StartFlag = case BlockIdx =:= 0 of true -> ?FLAG_CHUNK_START; false -> 0 end,
    Flags = StartFlag bor ?FLAG_CHUNK_END bor ExtraFlags,
    compress_32(CV, Block, Counter, 64, Flags);
chunk_blocks(Bin, CV, Counter, BlockIdx, ExtraFlags) when byte_size(Bin) < 64 ->
    Len = byte_size(Bin),
    PadBits = (64 - Len) * 8,
    Block = <<Bin/binary, 0:PadBits>>,
    StartFlag = case BlockIdx =:= 0 of true -> ?FLAG_CHUNK_START; false -> 0 end,
    Flags = StartFlag bor ?FLAG_CHUNK_END bor ExtraFlags,
    compress_32(CV, Block, Counter, Len, Flags);
chunk_blocks(<<Block:64/binary, Rest/binary>>, CV, Counter, BlockIdx, ExtraFlags) ->
    StartFlag = case BlockIdx =:= 0 of true -> ?FLAG_CHUNK_START; false -> 0 end,
    CV1 = compress_words(CV, Block, Counter, 64, StartFlag),
    chunk_blocks(Rest, CV1, Counter, BlockIdx + 1, ExtraFlags).

compress_32(CV, Block, Counter, BlockLen, Flags) ->
    {O0, O1, O2, O3, O4, O5, O6, O7} = compress_words(CV, Block, Counter, BlockLen, Flags),
    <<O0:32/little, O1:32/little, O2:32/little, O3:32/little,
      O4:32/little, O5:32/little, O6:32/little, O7:32/little>>.

compress_words({H0, H1, H2, H3, H4, H5, H6, H7}, Block, Counter, BlockLen, Flags) ->
    <<M0:32/little, M1:32/little, M2:32/little, M3:32/little,
      M4:32/little, M5:32/little, M6:32/little, M7:32/little,
      M8:32/little, M9:32/little, M10:32/little, M11:32/little,
      M12:32/little, M13:32/little, M14:32/little, M15:32/little>> = Block,
    C0 = Counter band 16#ffffffff,
    C1 = (Counter bsr 32) band 16#ffffffff,
    S0 = {H0, H1, H2, H3, H4, H5, H6, H7,
          ?B3_IV0, ?B3_IV1, ?B3_IV2, ?B3_IV3, C0, C1, BlockLen, Flags},
    M = {M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15},
    %% 7 rounds with message permutation between rounds
    S1 = round_fn(S0, M),
    MP1 = permute_m(M),
    S2 = round_fn(S1, MP1),
    MP2 = permute_m(MP1),
    S3 = round_fn(S2, MP2),
    MP3 = permute_m(MP2),
    S4 = round_fn(S3, MP3),
    MP4 = permute_m(MP3),
    S5 = round_fn(S4, MP4),
    MP5 = permute_m(MP4),
    S6 = round_fn(S5, MP5),
    MP6 = permute_m(MP5),
    S7 = round_fn(S6, MP6),
    {V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15} = S7,
    O0 = (V0 bxor V8) band 16#ffffffff,
    O1 = (V1 bxor V9) band 16#ffffffff,
    O2 = (V2 bxor V10) band 16#ffffffff,
    O3 = (V3 bxor V11) band 16#ffffffff,
    O4 = (V4 bxor V12) band 16#ffffffff,
    O5 = (V5 bxor V13) band 16#ffffffff,
    O6 = (V6 bxor V14) band 16#ffffffff,
    O7 = (V7 bxor V15) band 16#ffffffff,
    {O0, O1, O2, O3, O4, O5, O6, O7}.
permute_m({M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15}) ->
    {M2, M6, M3, M10, M7, M0, M4, M13, M1, M11, M12, M5, M9, M14, M15, M8}.

round_fn(S, {M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15}) ->
    %% Columns
    S1 = g(S, 1, 5, 9, 13, M0, M1),
    S2 = g(S1, 2, 6, 10, 14, M2, M3),
    S3 = g(S2, 3, 7, 11, 15, M4, M5),
    S4 = g(S3, 4, 8, 12, 16, M6, M7),
    %% Diagonals
    S5 = g(S4, 1, 6, 11, 16, M8, M9),
    S6 = g(S5, 2, 7, 12, 13, M10, M11),
    S7 = g(S6, 3, 8, 9, 14, M12, M13),
    g(S7, 4, 5, 10, 15, M14, M15).

g(S, IA, IB, IC, ID, MX, MY) ->
    A0 = element(IA, S),
    B0 = element(IB, S),
    C0 = element(IC, S),
    D0 = element(ID, S),
    A1 = (A0 + B0 + MX) band 16#ffffffff,
    D1 = rotr32(D0 bxor A1, 16),
    C1 = (C0 + D1) band 16#ffffffff,
    B1 = rotr32(B0 bxor C1, 12),
    A2 = (A1 + B1 + MY) band 16#ffffffff,
    D2 = rotr32(D1 bxor A2, 8),
    C2 = (C1 + D2) band 16#ffffffff,
    B2 = rotr32(B1 bxor C2, 7),
    setelement(ID, setelement(IC, setelement(IB, setelement(IA, S, A2), B2), C2), D2).

rotr32(X, N) ->
    ((X bsr N) bor (X bsl (32 - N))) band 16#ffffffff.

%%--------------------------------------------------------------------
%% Wot Objects & Staging
%%--------------------------------------------------------------------

encode_chunk_cbor(Data) when is_binary(Data) ->
    wot_ref:cbor_encode([1, {bytes, Data}]).

encode_blob_inline_cbor(Data) when is_binary(Data) ->
    wot_ref:cbor_encode([0, #{0 => 0, 1 => byte_size(Data), 2 => {bytes, Data}}]).

encode_blob_chunked_cbor(TotalSize, Chunks) when is_integer(TotalSize), is_list(Chunks) ->
    Entries = [
        #{0 => {bytes, wot_ref:parse_blake3(Cid)}, 1 => Len}
        || {Cid, Len} <- Chunks
    ],
    wot_ref:cbor_encode([0, #{0 => 1, 1 => TotalSize, 2 => Entries}]).

encode_tree_cbor(Entries) when is_list(Entries) ->
    Normalized = [normalize_tree_entry(E) || E <- Entries],
    Sorted = lists:sort(
        fun({NameA0, KindA, _, _}, {NameB0, KindB, _, _}) ->
            NameA = wot_ref:to_bin(NameA0),
            NameB = wot_ref:to_bin(NameB0),
            KeyA = case KindA of 3 -> <<NameA/binary, "/">>; _ -> NameA end,
            KeyB = case KindB of 3 -> <<NameB/binary, "/">>; _ -> NameB end,
            KeyA =< KeyB
        end,
        Normalized
    ),
    CborEntries = [
        begin
            Base = #{
                0 => {bytes, wot_ref:to_bin(Name)},
                1 => Kind,
                2 => {bytes, wot_ref:parse_blake3(Id)}
            },
            case Size of
                undefined -> Base;
                S -> Base#{3 => S}
            end
        end
        || {Name, Kind, Id, Size} <- Sorted
    ],
    wot_ref:cbor_encode([2, #{0 => CborEntries}]).

normalize_tree_entry({Name, Kind, Id}) -> {Name, Kind, Id, 0};
normalize_tree_entry({Name, Kind, Id, Size}) -> {Name, Kind, Id, Size}.

encode_revision_cbor(Opts) when is_map(Opts) ->
    TreeId = wot_ref:parse_blake3(maps:get(tree_id, Opts)),
    Parents = [ {bytes, wot_ref:parse_blake3(P)} || P <- maps:get(parents, Opts, []) ],
    Changed = maps:get(changed, Opts, []),
    Cid16 = case maps:get(change_id, Opts, undefined) of
        undefined -> uuid_v4_bytes();
        B when is_binary(B), byte_size(B) =:= 16 -> B;
        Str ->
            Clean = binary:replace(wot_ref:to_bin(Str), <<"-">>, <<>>, [global]),
            binary:decode_hex(Clean)
    end,
    Desc = wot_ref:to_bin(maps:get(description, Opts, <<"test">>)),
    Uid = wot_ref:to_bin(maps:get(user_id, Opts, <<"alice">>)),
    UName = wot_ref:to_bin(maps:get(user_name, Opts, Uid)),
    UEmail = wot_ref:to_bin(maps:get(user_email, Opts, <<Uid/binary, "@wot.local">>)),
    ByMap0 = #{0 => Uid, 2 => UName, 3 => UEmail},
    ByMap = case maps:get(via, Opts, []) of
        [] -> ByMap0;
        Via -> ByMap0#{1 => [#{0 => K, 1 => wot_ref:to_bin(Id)} || {K, Id} <- Via]}
    end,
    NowNs = maps:get(now_ns, Opts, erlang:system_time(nanosecond)),
    TsMap = #{0 => NowNs, 1 => 0, 2 => NowNs, 3 => 0},
    Base = #{
        0 => {bytes, TreeId},
        1 => Parents,
        2 => Changed,
        3 => {bytes, Cid16},
        4 => Desc,
        5 => ByMap,
        6 => #{},
        7 => TsMap
    },
    WithPreds = case maps:get(predecessors, Opts, []) of
        [] -> Base;
        Preds -> Base#{11 => [{bytes, wot_ref:parse_blake3(P)} || P <- Preds]}
    end,
    wot_ref:cbor_encode([3, WithPreds]).

put_raw_object(CborBytes) ->
    put_raw_object(wot_engine_port, CborBytes).

put_raw_object(EnginePort, CborBytes) when is_binary(CborBytes) ->
    {_Root32, ObjId, Packets} = bao_encode_chunks(CborBytes),
    StartReq = #{
        <<"op">> => <<"put_obj_start">>,
        <<"id">> => ObjId,
        <<"total_len">> => byte_size(CborBytes)
    },
    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(EnginePort, StartReq, <<>>, 15000),
    lists:foreach(
        fun({Idx, Pkt}) ->
            ChunkReq = #{
                <<"op">> => <<"put_obj_chunk">>,
                <<"id">> => ObjId,
                <<"chunk_idx">> => Idx
            },
            {ok, #{<<"ok">> := true}, _, _} = wot_port:call(EnginePort, ChunkReq, Pkt, 15000)
        end,
        lists:zip(lists:seq(0, length(Packets) - 1), Packets)
    ),
    {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} =
        wot_port:call(EnginePort, #{<<"op">> => <<"put_obj_end">>, <<"id">> => ObjId}, <<>>, 15000),
    {ok, ObjId, Data}.

get_raw_object(ObjId) ->
    get_raw_object(wot_engine_port, ObjId).

get_raw_object(EnginePort, ObjId) ->
    ObjIdStr = wot_ref:format_blake3(wot_ref:parse_blake3(ObjId)),
    case wot_port:call(EnginePort, #{<<"op">> => <<"get_obj_start">>, <<"id">> => ObjIdStr}, <<>>, 15000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"chunks">> := Chunks, <<"total_len">> := Total}}, _, _} ->
            Packets = [
                begin
                    {ok, #{<<"ok">> := true}, Pkt, _} = wot_port:call(
                        EnginePort,
                        #{<<"op">> => <<"get_obj_chunk">>, <<"id">> => ObjIdStr, <<"chunk_idx">> => Idx},
                        <<>>,
                        15000
                    ),
                    Pkt
                end
                || Idx <- lists:seq(0, Chunks - 1)
            ],
            _ = wot_port:call(EnginePort, #{<<"op">> => <<"get_obj_end">>, <<"id">> => ObjIdStr}, <<>>, 5000),
            bao_verify_chunks(wot_ref:parse_blake3(ObjIdStr), Total, Packets);
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, Err};
        Err ->
            Err
    end.

%%--------------------------------------------------------------------
%% Auth, Keypairs & SSHSIG Helpers
%%--------------------------------------------------------------------

gen_ed25519_keypair() ->
    crypto:generate_key(eddsa, ed25519).

openssh_ed25519_pubkey(Pub32) when byte_size(Pub32) =:= 32 ->
    Blob = <<11:32/big, "ssh-ed25519", 32:32/big, Pub32:32/binary>>,
    B64 = base64:encode(Blob),
    <<"ssh-ed25519 ", B64/binary, " test@wot">>.

gen_sk_ed25519_keypair(App0) ->
    App = wot_ref:to_bin(App0),
    {Pub32, Priv32} = crypto:generate_key(eddsa, ed25519),
    AppLen = byte_size(App),
    Blob = <<26:32/big, "sk-ssh-ed25519@openssh.com", 32:32/big, Pub32:32/binary, AppLen:32/big, App/binary>>,
    B64 = base64:encode(Blob),
    OpenSsh = <<"sk-ssh-ed25519@openssh.com ", B64/binary, " fido2@test">>,
    {OpenSsh, Pub32, Priv32, App}.

sign_sk_sshsig(Namespace0, Message, Pub32, Priv32, App0, Flags, Counter) ->
    Ns = wot_ref:to_bin(Namespace0),
    App = wot_ref:to_bin(App0),
    NsLen = byte_size(Ns),
    MsgHash = crypto:hash(sha256, Message),
    InnerSigned = <<
        "SSHSIG",
        NsLen:32/big, Ns/binary,
        0:32/big,
        6:32/big, "sha256",
        32:32/big, MsgHash:32/binary
    >>,
    AppHash = crypto:hash(sha256, App),
    InnerHash = crypto:hash(sha256, InnerSigned),
    SkPayload = <<AppHash:32/binary, Flags:8, Counter:32/big, InnerHash:32/binary>>,
    RawSig64 = crypto:sign(eddsa, none, SkPayload, [Priv32, ed25519]),
    AppLen = byte_size(App),
    PubBlob = <<26:32/big, "sk-ssh-ed25519@openssh.com", 32:32/big, Pub32:32/binary, AppLen:32/big, App/binary>>,
    SigBlob = <<26:32/big, "sk-ssh-ed25519@openssh.com", 64:32/big, RawSig64:64/binary, Flags:8, Counter:32/big>>,
    RawSshSig = <<
        "SSHSIG",
        1:32/big,
        (byte_size(PubBlob)):32/big, PubBlob/binary,
        NsLen:32/big, Ns/binary,
        0:32/big,
        6:32/big, "sha256",
        (byte_size(SigBlob)):32/big, SigBlob/binary
    >>,
    armor_sshsig(RawSshSig).

sign_ed25519_sshsig(Namespace0, Message, Pub32, Priv32) ->
    Ns = wot_ref:to_bin(Namespace0),
    NsLen = byte_size(Ns),
    MsgHash = crypto:hash(sha256, Message),
    InnerSigned = <<
        "SSHSIG",
        NsLen:32/big, Ns/binary,
        0:32/big,
        6:32/big, "sha256",
        32:32/big, MsgHash:32/binary
    >>,
    RawSig64 = crypto:sign(eddsa, none, InnerSigned, [Priv32, ed25519]),
    PubBlob = <<11:32/big, "ssh-ed25519", 32:32/big, Pub32:32/binary>>,
    SigBlob = <<11:32/big, "ssh-ed25519", 64:32/big, RawSig64:64/binary>>,
    RawSshSig = <<
        "SSHSIG",
        1:32/big,
        (byte_size(PubBlob)):32/big, PubBlob/binary,
        NsLen:32/big, Ns/binary,
        0:32/big,
        6:32/big, "sha256",
        (byte_size(SigBlob)):32/big, SigBlob/binary
    >>,
    armor_sshsig(RawSshSig).

armor_sshsig(Raw) ->
    B64 = base64:encode(Raw),
    Lines = split_70(B64),
    iolist_to_binary([
        <<"-----BEGIN SSH SIGNATURE-----\n">>,
        [[L, <<"\n">>] || L <- Lines],
        <<"-----END SSH SIGNATURE-----\n">>
    ]).

split_70(<<>>) -> [];
split_70(Bin) when byte_size(Bin) =< 70 -> [Bin];
split_70(<<Chunk:70/binary, Rest/binary>>) -> [Chunk | split_70(Rest)].

login_user_ed25519(UserId, Pub32, Priv32) ->
    {ok, #{<<"challenge_id">> := Cid}} = wot_auth:auth_challenge(UserId, Pub32),
    {ok, Msg} = wot_auth:challenge_signing_bytes(Cid),
    Sig = crypto:sign(eddsa, none, Msg, [Priv32, ed25519]),
    case wot_auth:auth_verify(Cid, Pub32, Sig) of
        {ok, #{<<"session_token">> := Tok} = Res} ->
            {ok, Ctx} = wot_auth:authenticate_token(Tok),
            {ok, Tok, Res, Ctx};
        Err ->
            Err
    end.

login_user_sk(UserId, SkOpenSshPub, Pub32, Priv32, App, Flags, Counter) ->
    {ok, #{<<"challenge_id">> := Cid}} = wot_auth:auth_challenge(UserId, SkOpenSshPub),
    {ok, Msg} = wot_auth:challenge_signing_bytes(Cid),
    PemSig = sign_sk_sshsig(<<"wot-login-v1">>, Msg, Pub32, Priv32, App, Flags, Counter),
    case wot_auth:auth_verify(Cid, SkOpenSshPub, PemSig) of
        {ok, #{<<"session_token">> := Tok} = Res} ->
            {ok, Ctx} = wot_auth:authenticate_token(Tok),
            {ok, Tok, Res, Ctx};
        Err ->
            Err
    end.

make_self_signed_cert(Pub32, Priv32) ->
    ECKey = {'ECPrivateKey', 1, Priv32, {namedCurve, {1, 3, 101, 112}}, Pub32, asn1_NOVALUE},
    #{cert := CertDer} = public_key:pkix_test_root_cert("wot-machine", [{key, ECKey}]),
    KeyDer = {'ECPrivateKey', public_key:der_encode('ECPrivateKey', ECKey)},
    {CertDer, KeyDer}.

%%--------------------------------------------------------------------
%% TLS 1.3 & Unix Domain Socket Wire Transport
%%--------------------------------------------------------------------

tls_connect(Port) ->
    tls_connect(Port, #{}).

tls_connect(Port, Opts) ->
    ExpectedSpki = maps:get(expected_spki_raw, Opts, wot_api_sup:brain_spki_sha256_raw()),
    VerifyFun = {
        fun
            (Cert, {bad_cert, selfsigned_peer}, UserState) ->
                verify_cert_spki(Cert, ExpectedSpki, UserState);
            (Cert, {bad_cert, unknown_ca}, UserState) ->
                verify_cert_spki(Cert, ExpectedSpki, UserState);
            (_Cert, {extension, _}, UserState) ->
                {unknown, UserState};
            (_Cert, valid, UserState) ->
                {valid, UserState};
            (Cert, valid_peer, UserState) ->
                verify_cert_spki(Cert, ExpectedSpki, UserState);
            (_Cert, Reason, _UserState) ->
                {fail, Reason}
        end,
        ok
    },
    BaseOpts = [
        {versions, ['tlsv1.3']},
        binary,
        {active, false},
        {cacerts, [wot_api_sup:brain_cert_der()]},
        {verify, verify_peer},
        {verify_fun, VerifyFun}
    ],
    SslOpts = case maps:get(client_cert, Opts, undefined) of
        {CertDer, KeyDer} ->
            [{certs_keys, [#{cert => CertDer, key => KeyDer}]} | BaseOpts];
        undefined ->
            BaseOpts
    end,
    {ok, Sock} = ssl:connect("127.0.0.1", Port, SslOpts, 10000),
    {ok, {ssl, Sock}}.

verify_cert_spki(_Cert, undefined, UserState) ->
    {valid, UserState};
verify_cert_spki(OtpCert, ExpectedSpki, UserState) ->
    CertDer = public_key:pkix_encode('OTPCertificate', OtpCert, otp),
    PlainCert = public_key:pkix_decode_cert(CertDer, plain),
    Tbs = element(2, PlainCert),
    Spki = element(8, Tbs),
    SpkiDer = public_key:der_encode('SubjectPublicKeyInfo', Spki),
    case crypto:hash(sha256, SpkiDer) =:= ExpectedSpki of
        true -> {valid, UserState};
        false -> {fail, spki_mismatch}
    end.

unix_connect(SockPath0) ->
    SockPath = case is_binary(SockPath0) of
        true -> unicode:characters_to_list(SockPath0);
        false -> SockPath0
    end,
    {ok, Sock} = gen_tcp:connect({local, SockPath}, 0, [binary, {active, false}], 5000),
    {ok, {tcp, Sock}}.

transport_close({ssl, S}) -> _ = ssl:close(S), ok;
transport_close({tcp, S}) -> _ = gen_tcp:close(S), ok.

wire_call(Sock, HeaderMap, RawPayload) ->
    wire_call_stream(Sock, HeaderMap, [{RawPayload, []}]).

wire_call_stream(Sock, HeaderMap, [{FirstPayload, FollowUps}]) ->
    wire_send_frames(Sock, [{HeaderMap, FirstPayload} | FollowUps]),
    read_reply_frames(Sock, HeaderMap);
wire_call_stream(Sock, HeaderMap, FollowUps) when is_list(FollowUps) ->
    wire_send_frames(Sock, [{HeaderMap, <<>>} | FollowUps]),
    read_reply_frames(Sock, HeaderMap).

wire_send_frames(Sock, Frames) ->
    Bytes = iolist_to_binary([wot_api_sup:encode_frame(H, P) || {H, P} <- Frames]),
    ok = transport_send(Sock, Bytes).

read_reply_frames(Sock, ReqHeader) ->
    {ok, FirstHdr, FirstPayload, Buf1} = read_one_wire_frame(Sock, <<>>),
    ExtraCount = expected_reply_followups(ReqHeader, FirstHdr),
    {ok, Extras} = read_n_wire_frames(Sock, ExtraCount, Buf1, []),
    [{FirstHdr, FirstPayload} | Extras].

expected_reply_followups(ReqHdr, #{<<"ok">> := true, <<"data">> := Data}) when is_map(Data) ->
    Op = maps:get(<<"op">>, ReqHdr, <<>>),
    case Op of
        <<"read">> -> maps:get(<<"chunks">>, Data, 0);
        <<"fetch_obj">> -> maps:get(<<"chunks">>, Data, 0);
        <<"sync_pull">> ->
            case maps:get(<<"stream_chunks">>, Data, undefined) of
                N when is_integer(N), N >= 0 ->
                    N;
                _ ->
                    case maps:get(<<"pack_stream">>, Data, []) of
                        [_ | _] -> 1;
                        Bin when is_binary(Bin), byte_size(Bin) > 0 -> 1;
                        _ -> 0
                    end
            end;
        _ -> 0
    end;
expected_reply_followups(_, _) ->
    0.

read_n_wire_frames(_Sock, 0, _Buf, Acc) ->
    {ok, lists:reverse(Acc)};
read_n_wire_frames(Sock, N, Buf0, Acc) ->
    {ok, Hdr, Payload, Buf1} = read_one_wire_frame(Sock, Buf0),
    read_n_wire_frames(Sock, N - 1, Buf1, [{Hdr, Payload} | Acc]).

read_one_wire_frame(Sock, Buf) ->
    case wot_api_sup:decode_frame(Buf) of
        {ok, Hdr, Payload, Rest} ->
            {ok, Hdr, Payload, Rest};
        more ->
            case transport_recv(Sock, 0, 15000) of
                {ok, Chunk} ->
                    read_one_wire_frame(Sock, <<Buf/binary, Chunk/binary>>);
                Err ->
                    Err
            end;
        Err ->
            Err
    end.

transport_send({ssl, S}, Data) -> ssl:send(S, Data);
transport_send({tcp, S}, Data) -> gen_tcp:send(S, Data).

transport_recv({ssl, S}, Len, Timeout) -> ssl:recv(S, Len, Timeout);
transport_recv({tcp, S}, Len, Timeout) -> gen_tcp:recv(S, Len, Timeout).

%%--------------------------------------------------------------------
%% VCS & Utility Helpers
%%--------------------------------------------------------------------

commit_file(CallerCtx, Repo, ChangeIdOpt, BaseRevOpt, Path, Bytes, Desc) ->
    Edit = #{<<"kind">> => <<"write_bytes">>, <<"path">> => wot_ref:to_bin(Path), <<"total_bytes">> => byte_size(Bytes)},
    Args0 = #{
        <<"repo">> => wot_ref:to_bin(Repo),
        <<"edits">> => [Edit],
        <<"description">> => wot_ref:to_bin(Desc)
    },
    Args1 = case ChangeIdOpt of
        undefined -> Args0;
        Cid -> Args0#{<<"change_id">> => wot_ref:to_bin(Cid)}
    end,
    Args = case BaseRevOpt of
        undefined -> Args1;
        Base -> Args1#{<<"base_rev">> => wot_ref:to_bin(Base)}
    end,
    wot_api_srv:dispatch(CallerCtx, <<"commit">>, Args, Bytes).

wait_until(Fun, TimeoutMs) when TimeoutMs =< 0 ->
    Fun();
wait_until(Fun, TimeoutMs) ->
    case Fun() of
        true ->
            true;
        false ->
            timer:sleep(25),
            wait_until(Fun, TimeoutMs - 25)
    end.

uuid_v4_bytes() ->
    <<A:48, _:4, B:12, _:2, C:62>> = crypto:strong_rand_bytes(16),
    <<A:48, 4:4, B:12, 2:2, C:62>>.

uuid_v4_str() ->
    <<A:32, B:16, C:16, D:16, E:48>> = uuid_v4_bytes(),
    iolist_to_binary(io_lib:format(
        "~8.16.0b-~4.16.0b-~4.16.0b-~4.16.0b-~12.16.0b",
        [A, B, C, D, E]
    )).
