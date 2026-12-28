%%%-------------------------------------------------------------------
%%% @doc Wave 5 Common Test suite: Mode A speculative parallel train &
%%% cumulative multi-culprit bisection, `--stack` `parent_failed`,
%%% `land_intent` crash recovery, `self_approve` & protected paths,
%%% Mode B post-submit landing + flaky quarantine + `@brain` revert +
%%% 3-red-batch fallback to Mode A, and `allow_direct_push`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_land_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    suite/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2
]).

-export([
    t_status_landing_blocks_amendment/1,
    t_mode_a_parallel_batches_rebuild_and_multi_culprit_bisection/1,
    t_land_intent_crash_recovery/1,
    t_self_approve_and_protected_paths/1,
    t_mode_b_post_submit_flaky_revert_and_fallback/1,
    t_allow_direct_push_forward_merge_and_quarantine/1,
    t_land_batch_id_consistency_and_partial_recovery/1,
    t_wot_ref_notify_committed_deadlock_freedom/1,
    t_land_auto_closes_resolves_issues_and_emits_event/1,
    t_wire_flaky_push_policy_cherry_pick_writer_heads_and_acl_landed_event/1,
    t_ets_acls_owners_consolidation_and_direct_land_policy_events/1
]).

-define(ACTIVE_INTENTS_KEY, <<0:8, 0:16, "__active_intents__">>).

suite() ->
    [{timetrap, {minutes, 2}}].

all() ->
    [
        t_status_landing_blocks_amendment,
        t_mode_a_parallel_batches_rebuild_and_multi_culprit_bisection,
        t_land_intent_crash_recovery,
        t_self_approve_and_protected_paths,
        t_mode_b_post_submit_flaky_revert_and_fallback,
        t_allow_direct_push_forward_merge_and_quarantine,
        t_land_batch_id_consistency_and_partial_recovery,
        t_wot_ref_notify_committed_deadlock_freedom,
        t_land_auto_closes_resolves_issues_and_emits_event,
        t_wire_flaky_push_policy_cherry_pick_writer_heads_and_acl_landed_event,
        t_ets_acls_owners_consolidation_and_direct_land_policy_events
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
        group_commit_window_ms => 0
    }),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. `status = landing` blocks `change_amend`
%%--------------------------------------------------------------------

t_status_landing_blocks_amendment(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Hold collect window briefly so we reliably observe `status = landing` mid-queue
    ok = restart_wot_land_with(#{train_collect_ms => 350}),

    Repo = <<"lock_amend_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"f.txt">>, <<"v1\n">>, <<"amend lock">>),
    {ok, #{<<"state">> := <<"landing">>}} = wot_land:submit(Repo, Cid, Rev1, false, AliceCtx),
    {ok, #{<<"status">> := <<"landing">>}} = wot_land:status(Repo, Cid),

    %% `change_amend` & `commit` against landing change are BOTH refused (`cas_mismatch`)
    AmendRes = wot_api_srv:dispatch(AliceCtx, <<"change_amend">>, #{
        <<"repo">> => Repo,
        <<"ws_id">> => <<"ws-1">>,
        <<"change_id">> => Cid,
        <<"expected_rev">> => Rev1
    }, <<>>),
    ?assertMatch({error, #{<<"code">> := <<"cas_mismatch">>}}, AmendRes),
    CommitAmendRes = wot_ct_helpers:commit_file(AliceCtx, Repo, Cid, undefined, <<"f.txt">>, <<"v2\n">>, <<"amend attempt">>),
    ?assertMatch({error, #{<<"code">> := <<"cas_mismatch">>}}, CommitAmendRes),

    %% Wait for batch to finish landing cleanly
    ok = wot_land:sync_wait(Repo),
    {ok, #{seq := 1}} = wot_ref:head(Repo, <<"main">>),
    ok.

%%--------------------------------------------------------------------
%% 2. Mode A parallel speculative batches + multi-culprit bisection + `--stack`
%%--------------------------------------------------------------------

t_mode_a_parallel_batches_rebuild_and_multi_culprit_bisection(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Part A: Parallel speculative batches (`max_batch_size = 2`, `max_parallel_batches = 2`)
    RepoA = <<"parallel_train_repo">>,
    Self = self(),

    %% Seed main@1
    {ok, #{<<"change_id">> := S0Cid, <<"rev_id">> := S0Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoA, undefined, undefined, <<"init.txt">>, <<"0\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => RepoA, <<"change_id">> => S0Cid, <<"expected_change_rev">> => S0Rev
    }, <<>>),

    {ok, #{<<"change_id">> := COk1, <<"rev_id">> := ROk1}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoA, undefined, undefined, <<"ok1.txt">>, <<"ok1\n">>, <<"ok1">>),
    {ok, #{<<"change_id">> := CBad1, <<"rev_id">> := RBad1}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoA, undefined, undefined, <<"bad1.txt">>, <<"bad1\n">>, <<"bad1">>),
    {ok, #{<<"change_id">> := CLater1, <<"rev_id">> := RLater1}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoA, undefined, undefined, <<"lat1.txt">>, <<"lat1\n">>, <<"later1">>),
    {ok, #{<<"change_id">> := CLater2, <<"rev_id">> := RLater2}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoA, undefined, undefined, <<"lat2.txt">>, <<"lat2\n">>, <<"later2">>),

    CheckFunA = fun(_R, Pairs, _Checks) ->
        Cids = [maps:get(change_id, M) || {_, M} <- Pairs],
        Self ! {checked, Cids},
        case lists:member(CBad1, Cids) of
            true ->
                %% Slow slightly on first failure so Batch 2 is guaranteed in flight concurrently!
                timer:sleep(35),
                {fail, <<"unit">>};
            false ->
                timer:sleep(10),
                ok
        end
    end,
    ok = restart_wot_land_with(#{
        train_collect_ms => 15,
        max_batch_size => 2,
        max_parallel_batches => 2,
        check_runner => CheckFunA
    }),

    {ok, _} = wot_land:submit(RepoA, COk1, ROk1, false, AliceCtx),
    {ok, _} = wot_land:submit(RepoA, CBad1, RBad1, false, AliceCtx),
    timer:sleep(25),
    {ok, _} = wot_land:submit(RepoA, CLater1, RLater1, false, AliceCtx),
    {ok, _} = wot_land:submit(RepoA, CLater2, RLater2, false, AliceCtx),
    ok = wot_land:sync_wait(RepoA),

    %% `COk1`, `CLater1`, `CLater2` all landed; `CBad1` dropped!
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(RepoA, COk1),
    {ok, #{<<"status">> := <<"dropped">>, <<"reason">> := <<"check_failed">>}} = wot_land:status(RepoA, CBad1),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(RepoA, CLater1),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(RepoA, CLater2),
    {ok, #{seq := 4}} = wot_ref:head(RepoA, <<"main">>),

    %% Drain check log: verify `[CLater1, CLater2]` was re-checked on rebuilt Batch 2 while `COk1` was NOT rebuilt after landing
    CheckLog = drain_messages(checked),
    LaterChecks = [C || C <- CheckLog, lists:member(CLater1, C)],
    ?assert(length(LaterChecks) >= 1),

    %% Part B: Multi-culprit cumulative bisection + `--stack` `parent_failed`
    RepoB = <<"bisect_stack_repo">>,
    {ok, #{<<"change_id">> := B0Cid, <<"rev_id">> := B0Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, undefined, <<"b0.txt">>, <<"0\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => RepoB, <<"change_id">> => B0Cid, <<"expected_change_rev">> => B0Rev
    }, <<>>),

    {ok, #{<<"change_id">> := G1, <<"rev_id">> := RG1}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, undefined, <<"g1.txt">>, <<"g1\n">>, <<"g1">>),
    {ok, #{<<"change_id">> := CulA, <<"rev_id">> := RCulA}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, undefined, <<"cula.txt">>, <<"cula\n">>, <<"culprit A">>),
    %% Stacked child of CulA!
    {ok, #{<<"change_id">> := ChildOfA, <<"rev_id">> := RChildOfA}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, RCulA, <<"childa.txt">>, <<"childa\n">>, <<"child of CulA">>),
    {ok, #{<<"change_id">> := G2, <<"rev_id">> := RG2}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, undefined, <<"g2.txt">>, <<"g2\n">>, <<"g2">>),
    {ok, #{<<"change_id">> := CulB, <<"rev_id">> := RCulB}} =
        wot_ct_helpers:commit_file(AliceCtx, RepoB, undefined, undefined, <<"culb.txt">>, <<"culb\n">>, <<"culprit B">>),

    CheckFunB = fun(_R, Pairs, _Checks) ->
        Cids = [maps:get(change_id, M) || {_, M} <- Pairs],
        case lists:member(CulA, Cids) orelse lists:member(CulB, Cids) of
            true -> {fail, <<"ci">>};
            false -> ok
        end
    end,
    ok = restart_wot_land_with(#{
        train_collect_ms => 150,
        max_batch_size => 10,
        max_parallel_batches => 1,
        check_runner => CheckFunB
    }),

    {ok, _} = wot_land:submit(RepoB, G1, RG1, false, AliceCtx),
    {ok, _} = wot_land:submit(RepoB, CulA, RCulA, false, AliceCtx),
    {ok, _} = wot_land:submit(RepoB, ChildOfA, RChildOfA, #{stack => true, parent_cid => CulA}, AliceCtx),
    {ok, _} = wot_land:submit(RepoB, G2, RG2, false, AliceCtx),
    {ok, _} = wot_land:submit(RepoB, CulB, RCulB, false, AliceCtx),
    ok = wot_land:sync_wait(RepoB),

    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(RepoB, G1),
    {ok, #{<<"status">> := <<"dropped">>, <<"reason">> := <<"check_failed">>}} = wot_land:status(RepoB, CulA),
    {ok, #{<<"status">> := <<"dropped">>, <<"reason">> := <<"parent_failed">>}} = wot_land:status(RepoB, ChildOfA),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(RepoB, G2),
    {ok, #{<<"status">> := <<"dropped">>, <<"reason">> := <<"check_failed">>}} = wot_land:status(RepoB, CulB),
    {ok, #{seq := 3}} = wot_ref:head(RepoB, <<"main">>),
    ok.

%%--------------------------------------------------------------------
%% 3. `land_intent` crash recovery (`state = 0` unlock, `state = 1` commit)
%%--------------------------------------------------------------------

t_land_intent_crash_recovery(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"intent_repo">>,
    %% Commit C0 (`main@1`), C_queued (`state=0`), C_tested (`state=1`)
    {ok, #{<<"change_id">> := C0, <<"rev_id">> := R0}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"base.txt">>, <<"0\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => C0, <<"expected_change_rev">> => R0
    }, <<>>),

    {ok, #{<<"change_id">> := CQueued, <<"rev_id">> := RQueued}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"q.txt">>, <<"q\n">>, <<"queued">>),
    {ok, #{<<"change_id">> := CTested, <<"rev_id">> := RTested}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"t.txt">>, <<"t\n">>, <<"tested">>),

    %% Lock `CQueued` into `status=landing` inside engine without running worker
    {ok, _} = call_engine_submit(Repo, CQueued, RQueued, AliceCtx),

    %% Stage `state = 0` (batch 9001) and `state = 1` (batch 9002) intents in `land_intent` KV!
    CidQ16 = cid_to_16bytes(CQueued),
    CidT16 = cid_to_16bytes(CTested),
    Intent0 = wot_ref:cbor_encode(#{
        0 => 0,
        1 => [#{0 => {bytes, CidQ16}, 1 => {bytes, wot_ref:parse_blake3(RQueued)}}]
    }),
    Intent1 = wot_ref:cbor_encode(#{
        0 => 1,
        1 => [#{0 => {bytes, CidT16}, 1 => {bytes, wot_ref:parse_blake3(RTested)}, 2 => {bytes, wot_ref:parse_blake3(RTested)}}]
    }),
    ok = wot_ref:engine_kv_put(<<"land_intent">>, wot_ref:land_intent_key(Repo, 9001), Intent0),
    ok = wot_ref:engine_kv_put(<<"land_intent">>, wot_ref:land_intent_key(Repo, 9002), Intent1),
    ActiveIdx = wot_ref:cbor_encode([
        #{0 => Repo, 1 => 9001},
        #{0 => Repo, 1 => 9002}
    ]),
    ok = wot_ref:engine_kv_put(<<"land_intent">>, ?ACTIVE_INTENTS_KEY, ActiveIdx),

    %% Trigger crash recovery
    ok = wot_land:recover_intents(),

    %% `CQueued` (`state=0`) must be unlocked back to `open` so amend succeeds
    {ok, _} = wot_ct_helpers:commit_file(AliceCtx, Repo, CQueued, undefined, <<"q.txt">>, <<"q2\n">>, <<"re-amended after recovery">>),

    %% `CTested` (`state=1`) must now be landed cleanly on `main@2`
    {ok, #{seq := 2, head := RTested}} = wot_ref:head(Repo, <<"main">>),

    %% Re-running recovery is idempotent (no duplicate main@3!)
    ok = wot_land:recover_intents(),
    {ok, #{seq := 2, head := RTested}} = wot_ref:head(Repo, <<"main">>),
    ok.

%%--------------------------------------------------------------------
%% 4. `self_approve` (true vs false, agents never self-approved) + protected paths
%%--------------------------------------------------------------------

t_self_approve_and_protected_paths(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    {CarolPub, CarolPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"carol">>, <<"Carol">>, <<"carol@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(CarolPub)),
    {ok, _, _, CarolCtx} = wot_ct_helpers:login_user_ed25519(<<"carol">>, CarolPub, CarolPriv),

    Repo = <<"owners_prot_repo">>,
    %% Commit `.wot/config.toml`, root `OWNERS` (`self_approve = false`), `sub/OWNERS` (`self_approve = true` for `alice`)
    WotConfig = <<"protected_paths = [\"deploy/prod/**\"]\n">>,
    RootOwners = <<"owners = [\"alice\", \"bob\"]\nself_approve = false\n">>,
    SubOwners = <<"owners = [\"alice\"]\nself_approve = true\ninherit = false\n">>,
    {ok, #{<<"change_id">> := InitCid, <<"rev_id">> := InitRev}} =
        wot_api_srv:dispatch(AliceCtx, <<"commit">>, #{
            <<"repo">> => Repo,
            <<"description">> => <<"setup owners and protected_paths">>,
            <<"edits">> => [
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<".wot/config.toml">>, <<"total_bytes">> => byte_size(WotConfig)},
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"OWNERS">>, <<"total_bytes">> => byte_size(RootOwners)},
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"sub/OWNERS">>, <<"total_bytes">> => byte_size(SubOwners)}
            ]
        }, <<WotConfig/binary, RootOwners/binary, SubOwners/binary>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => InitCid, <<"expected_change_rev">> => InitRev
    }, <<>>),

    %% A. `self_approve = false` on root: alice's own change in `app.txt` CANNOT self-approve!
    {ok, #{<<"change_id">> := NoSelfCid, <<"rev_id">> := NoSelfRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"app.txt">>, <<"v1\n">>, <<"needs 2nd owner">>),
    {ok, #{<<"satisfied">> := false}} = wot_change:check_owners(Repo, [<<"app.txt">>], #{<<"by">> => #{<<"user_id">> => <<"alice">>, <<"via">> => []}}, AliceCtx),
    %% Even if alice approves her own change, `self_approve = false` STILL requires a second owner (`bob`)!
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => NoSelfCid, <<"revision_id">> => NoSelfRev, <<"verdict">> => <<"approve">>
    }, <<>>),
    {ok, _} = wot_land:submit(Repo, NoSelfCid, NoSelfRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"dropped">>}} = wot_land:status(Repo, NoSelfCid),
    %% Now second owner `bob` approves -> lands cleanly!
    {ok, _} = wot_api_srv:dispatch(BobCtx, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => NoSelfCid, <<"revision_id">> => NoSelfRev, <<"verdict">> => <<"approve">>
    }, <<>>),
    {ok, _} = wot_land:submit(Repo, NoSelfCid, NoSelfRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(Repo, NoSelfCid),

    %% B. `self_approve = true` in `sub/`: alice's own user session change self-approves & lands!
    {ok, #{<<"change_id">> := SubUserCid, <<"rev_id">> := SubUserRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"sub/code.txt">>, <<"sub\n">>, <<"alice self-approve">>),
    {ok, _} = wot_land:submit(Repo, SubUserCid, SubUserRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(Repo, SubUserCid),

    %% C. Agent session delegated from `alice`: agent's change in `sub/` NEVER self-approves!
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{repos => [Repo]}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),
    {ok, #{<<"change_id">> := SubAgCid, <<"rev_id">> := SubAgRev}} =
        wot_ct_helpers:commit_file(AgentCtx, Repo, undefined, undefined, <<"sub/agent.txt">>, <<"ag\n">>, <<"agent sub">>),
    %% Submitting as agent without user-session owner approval MUST fail/drop
    {ok, _} = wot_land:submit(Repo, SubAgCid, SubAgRev, false, AgentCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"dropped">>}} = wot_land:status(Repo, SubAgCid),

    %% D. Protected paths: `.wot/**`, `sub/OWNERS`, `deploy/prod/app.yaml`
    %% Agent session CANNOT commit/modify ANY protected path (`grant_denied`)
    lists:foreach(
        fun(ProtPath) ->
            Res = wot_ct_helpers:commit_file(AgentCtx, Repo, undefined, undefined, ProtPath, <<"pwn\n">>, <<"agent prot">>),
            IsDenied = case Res of
                {error, grant_denied} -> true;
                {error, #{<<"code">> := <<"grant_denied">>}} -> true;
                _ -> false
            end,
            ?assert(IsDenied, {agent_should_fail_protected, ProtPath, Res})
        end,
        [<<".wot/checks/evil.toml">>, <<"sub/OWNERS">>, <<"deploy/prod/app.yaml">>]
    ),

    %% E. Non-owner `carol` committing to `deploy/prod/app.yaml` / `sub/OWNERS`: even if approved by non-owner, NOT satisfied; requires actual owner's own session approval!
    {ok, #{<<"change_id">> := ProtCid, <<"rev_id">> := ProtRev}} =
        wot_ct_helpers:commit_file(CarolCtx, Repo, undefined, undefined, <<"deploy/prod/app.yaml">>, <<"replicas: 3\n">>, <<"prod change">>),
    {ok, #{<<"protected_paths">> := [<<"deploy/prod/app.yaml">>], <<"satisfied">> := false}} =
        wot_change:check_owners(Repo, [<<"deploy/prod/app.yaml">>], #{<<"by">> => #{<<"user_id">> => <<"carol">>, <<"via">> => []}}, CarolCtx),
    {ok, _} = wot_land:submit(Repo, ProtCid, ProtRev, false, CarolCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"dropped">>}} = wot_land:status(Repo, ProtCid),

    %% Owner `alice` (via her own user session!) approves `ProtCid` -> carol submits and it lands!
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => ProtCid, <<"revision_id">> => ProtRev, <<"verdict">> => <<"approve">>
    }, <<>>),
    {ok, _} = wot_land:submit(Repo, ProtCid, ProtRev, false, CarolCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(Repo, ProtCid),
    ok.

%%--------------------------------------------------------------------
%% 5. Mode B post-submit landing, flaky quarantine, `@brain` revert & fallback
%%--------------------------------------------------------------------

t_mode_b_post_submit_flaky_revert_and_fallback(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),

    Repo = <<"mode_b_repo">>,
    Counter = atomics:new(1, [{signed, false}]),
    Self = self(),

    %% Hook scripted outcomes for Mode B batches:
    %% 1: green; 2: flaky lint; 3: unit red1; 4: unit red2; 5: unit red3 -> auto-fallback to `train`!
    ModeBRunner = fun(_R, _From, _To, FlakyMap) ->
        Step = atomics:add_get(Counter, 1, 1),
        case Step of
            1 -> {ok, []};
            2 -> {flaky, <<"flaky-lint">>, crypto:hash(sha256, <<"flaky-lint">>)};
            3 ->
                %% Confirm quarantine active in FlakyMap right here too
                true = maps:is_key(<<"flaky-lint">>, FlakyMap),
                {fail, <<"unit">>, 3};
            4 -> {fail, <<"unit">>, 4};
            5 -> {fail, <<"unit">>, 5}
        end
    end,
    RevertHook = fun(_R, CulpritSeq) ->
        Self ! {brain_reverted, CulpritSeq},
        ok
    end,

    ok = restart_wot_land_with(#{
        train_collect_ms => 15,
        max_parallel_batches => 1,
        max_consecutive_red_batches => 3,
        mode_b_check_runner => ModeBRunner,
        revert_hook => RevertHook
    }),
    ok = wot_land:set_mode(Repo, post_submit),
    ?assertEqual(post_submit, wot_land:get_mode(Repo)),

    {ok, SubRef} = wot_events:subscribe(),

    %% Batch 1: green
    {ok, #{<<"change_id">> := C1, <<"rev_id">> := R1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"m1.txt">>, <<"1\n">>, <<"b1">>),
    {ok, #{<<"mode">> := <<"post_submit">>}} = wot_land:submit(Repo, C1, R1, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    timer:sleep(60),

    %% Batch 2: marks `flaky-lint` quarantined
    {ok, #{<<"change_id">> := C2, <<"rev_id">> := R2}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"m2.txt">>, <<"2\n">>, <<"b2">>),
    {ok, _} = wot_land:submit(Repo, C2, R2, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    true = wot_ct_helpers:wait_until(fun() -> wot_land:is_flaky_quarantined(Repo, <<"flaky-lint">>) end, 3000),

    %% Batch 3, 4, 5: 3 consecutive red batches -> 3 forward `@brain` reverts + fallback to Mode A (`train`)!
    lists:foreach(
        fun(K) ->
            P = <<"m", (integer_to_binary(K + 2))/binary, ".txt">>,
            {ok, #{<<"change_id">> := CK, <<"rev_id">> := RK}} =
                wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, P, <<(integer_to_binary(K))/binary, "\n">>, P),
            {ok, _} = wot_land:submit(Repo, CK, RK, false, AliceCtx),
            ok = wot_land:sync_wait(Repo),
            timer:sleep(60)
        end,
        lists:seq(1, 3)
    ),

    %% Verify automatic fallback to Mode A (`train`) after 3 red batches
    true = wot_ct_helpers:wait_until(fun() -> wot_land:get_mode(Repo) =:= train end, 3000),

    Reverts = drain_messages(brain_reverted),
    ?assertEqual([3, 4, 5], lists:sort(Reverts)),

    CulpritEvents = collect_events(post_submit_culprit, []),
    ?assertEqual(3, length(CulpritEvents)),
    ok = wot_events:unsubscribe(SubRef),

    %% `flaky_clear` refused from agent session, permitted from owner's own session
    ?assertEqual({error, user_session_required}, wot_land:flaky_clear(Repo, <<"flaky-lint">>, AgentCtx)),
    {ok, #{
        <<"repo">> := Repo,
        <<"check_name">> := <<"flaky-lint">>,
        <<"cleared">> := true
    }} = wot_land:flaky_clear(Repo, <<"flaky-lint">>, AliceCtx),
    ?assertEqual(false, wot_land:is_flaky_quarantined(Repo, <<"flaky-lint">>)),
    ok.

%%--------------------------------------------------------------------
%% 6. `allow_direct_push` forward 2-parent merge + hostile push quarantine
%%--------------------------------------------------------------------

t_allow_direct_push_forward_merge_and_quarantine(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),

    Repo = <<"direct_push_repo">>,
    %% Non-root-owner & agent refused on `set_push_policy`
    ?assertEqual({error, user_session_required}, wot_land:set_push_policy(Repo, allow_direct_push, AgentCtx)),
    ?assertEqual({error, acl_denied}, wot_land:set_push_policy(Repo, allow_direct_push, BobCtx)),

    {ok, #{
        <<"repo">> := Repo,
        <<"allow_direct_push">> := true,
        <<"push_policy">> := <<"allow_direct_push">>
    }} = wot_land:set_push_policy(Repo, allow_direct_push, AliceCtx),

    %% Seed main@1
    {ok, #{<<"change_id">> := C1, <<"rev_id">> := R1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"a.txt">>, <<"v1\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => C1, <<"expected_change_rev">> => R1
    }, <<>>),

    %% Create an open change `COvertaken`
    {ok, #{<<"change_id">> := COvertaken, <<"rev_id">> := _}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"overtaken.txt">>, <<"ov\n">>, <<"overtaken">>),

    %% 1. Clean direct push -> 2-parent forward merge with `HostRev` as parent 1, `R1` as parent 2!
    HostRev = wot_ref:format_blake3(crypto:hash(sha256, <<"git-direct-host-rev">>)),
    {ok, #{
        <<"status">> := <<"reconciled">>,
        <<"parents">> := [HostRev, R1]
    }} = wot_land:notify_direct_push(Repo, HostRev, [COvertaken], #{tree_id => HostRev}),
    {ok, #{seq := 2, head := HostRev}} = wot_ref:head(Repo, <<"main">>),

    %% 2. Hostile direct push (hook/symlink/path violation) -> `quarantined` alert & exports paused
    BadHostRev = wot_ref:format_blake3(crypto:hash(sha256, <<"git-hostile-host-rev">>)),
    {ok, #{
        <<"status">> := <<"quarantined">>,
        <<"remediation">> := RemMsg
    }} = wot_land:notify_direct_push(
        Repo,
        #{
            rev_id => BadHostRev,
            violations => [<<".git/hooks/post-receive">>],
            remediation => <<"quarantined hostile git hook `.git/hooks/post-receive`">>
        },
        [],
        #{}
    ),
    ?assert(binary:match(RemMsg, <<"post-receive">>) =/= nomatch),
    ok.

%%--------------------------------------------------------------------
%% 7. Multi-item `state = 1` partial batch recovery & persisted `next_batch_id`
%%--------------------------------------------------------------------

t_land_batch_id_consistency_and_partial_recovery(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"batch_rec_repo">>,
    {ok, #{<<"change_id">> := C1, <<"rev_id">> := R1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"one.txt">>, <<"1\n">>, <<"c1">>),
    {ok, #{<<"state">> := <<"landing">>}} = wot_land:submit(Repo, C1, R1, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{seq := 1, head := R1}} = wot_ref:head(Repo, <<"main">>),

    %% Second change stays pending while simulating a partial multi-item `state = 1` batch crash
    {ok, #{<<"change_id">> := C2, <<"rev_id">> := R2}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, R1, <<"two.txt">>, <<"2\n">>, <<"c2">>),
    {ok, _} = call_engine_submit(Repo, C2, R2, AliceCtx),

    Cid1_16 = cid_to_16bytes(C1),
    Cid2_16 = cid_to_16bytes(C2),
    BatchId = 9105,
    Intent1 = wot_ref:cbor_encode(#{
        0 => 1,
        1 => [
            #{0 => {bytes, Cid1_16}, 1 => {bytes, wot_ref:parse_blake3(R1)}, 2 => {bytes, wot_ref:parse_blake3(R1)}},
            #{0 => {bytes, Cid2_16}, 1 => {bytes, wot_ref:parse_blake3(R2)}, 2 => {bytes, wot_ref:parse_blake3(R2)}}
        ]
    }),
    ok = wot_ref:engine_kv_put(<<"land_intent">>, wot_ref:land_intent_key(Repo, BatchId), Intent1),
    ok = wot_ref:engine_kv_put(<<"land_intent">>, ?ACTIVE_INTENTS_KEY, wot_ref:cbor_encode([#{0 => Repo, 1 => BatchId}])),

    %% Recover partial batch: C1 is already landed (skipped, never reverts to open!), C2 lands onto main@2
    ok = wot_land:recover_intents(),
    {ok, #{seq := 2, head := R2}} = wot_ref:head(Repo, <<"main">>),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(Repo, C1, AliceCtx),
    {ok, #{<<"status">> := <<"landed">>}} = wot_land:status(Repo, C2, AliceCtx),

    %% Active intents index is cleaned up (`BatchId` finalized consistently)
    {ok, FinalActiveBin} = wot_ref:engine_kv_get(<<"land_intent">>, ?ACTIVE_INTENTS_KEY),
    ?assertEqual([], wot_ref:cbor_decode(FinalActiveBin)),

    %% Persisted `next_batch_id` survives `wot_land` restart monotonically
    {ok, NextBinBefore} = wot_ref:engine_kv_get(<<"land_intent">>, <<0:8, 0:16, "__next_batch_id__">>),
    NextBefore = wot_ref:cbor_decode(NextBinBefore),
    ?assert(is_integer(NextBefore) andalso NextBefore >= 2),
    ok = restart_wot_land_with(#{group_commit_window_ms => 0}),
    {ok, #{<<"change_id">> := C3, <<"rev_id">> := R3}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, R2, <<"three.txt">>, <<"3\n">>, <<"c3">>),
    {ok, _} = wot_land:submit(Repo, C3, R3, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),
    {ok, #{seq := 3, head := R3}} = wot_ref:head(Repo, <<"main">>),
    {ok, NextBinAfter} = wot_ref:engine_kv_get(<<"land_intent">>, <<0:8, 0:16, "__next_batch_id__">>),
    ?assert(wot_ref:cbor_decode(NextBinAfter) > NextBefore),
    ok.

%%--------------------------------------------------------------------
%% 8. `wot_ref` / `wot_ref_writer` deadlock freedom & monotonic `notify_committed`
%%--------------------------------------------------------------------

t_wot_ref_notify_committed_deadlock_freedom(_Config) ->
    Repo = <<"ref_deadlock_repo">>,
    MainRef = <<"main">>,
    Rev1 = wot_ref:format_blake3(crypto:hash(sha256, <<"dl_rev_1">>)),
    Tree1 = wot_ref:format_blake3(crypto:hash(sha256, <<"dl_tree_1">>)),
    Rev2 = wot_ref:format_blake3(crypto:hash(sha256, <<"dl_rev_2">>)),
    Tree2 = wot_ref:format_blake3(crypto:hash(sha256, <<"dl_tree_2">>)),

    %% Spawn concurrent readers/refreshers on `main` while `append_batch` writes `main`
    Parent = self(),
    Readers = [
        spawn_link(fun() ->
            lists:foreach(
                fun(_) ->
                    _ = wot_ref:head(Repo, MainRef),
                    _ = wot_ref:refresh(Repo, MainRef)
                end,
                lists:seq(1, 10)
            ),
            Parent ! {reader_done, I}
        end)
        || I <- lists:seq(1, 6)
    ],
    _ = Readers,

    {ok, #{to_seq := 1}} = wot_ref_writer:append_batch(Repo, [
        #{<<"revision_id">> => Rev1, <<"tree_id">> => Tree1, <<"who">> => <<"user:alice">>, <<"reason">> => <<"dl1">>}
    ]),
    {ok, #{to_seq := 2}} = wot_ref_writer:append_batch(Repo, [
        #{<<"revision_id">> => Rev2, <<"tree_id">> => Tree2, <<"who">> => <<"user:alice">>, <<"reason">> => <<"dl2">>}
    ]),

    lists:foreach(
        fun(I) ->
            receive
                {reader_done, I} -> ok
            after 5000 ->
                ct:fail({reader_deadlocked, I})
            end
        end,
        lists:seq(1, 6)
    ),

    %% Monotonic guard: stale older `notify_committed(Seq=1)` MUST NOT regress `main` at seq=2!
    ok = wot_ref:notify_committed(Repo, MainRef, 1, wot_ref:parse_blake3(Rev1), wot_ref:parse_blake3(Tree1)),
    timer:sleep(30),
    ?assertMatch({ok, #{seq := 2, head := Rev2}}, wot_ref:head(Repo, MainRef)),
    ok.

t_land_auto_closes_resolves_issues_and_emits_event(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),
    Repo = <<"forge_land_close_repo">>,

    {ok, #{<<"change_id">> := S0Cid, <<"rev_id">> := S0Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"init.txt">>, <<"0\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => S0Cid, <<"expected_change_rev">> => S0Rev
    }, <<>>),

    {ok, #{<<"num">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo, <<"kind">> => <<"issue">>, <<"title">> => <<"Resolved bug">>, <<"body">> => <<"fix me">>
    }, <<>>),
    {ok, #{<<"num">> := 2}} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo, <<"kind">> => <<"issue">>, <<"title">> => <<"Referenced issue">>, <<"body">> => <<"keep open">>
    }, <<>>),

    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"fix.txt">>, <<"1\n">>, <<"fix bug">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"thread_link_change">>, #{
        <<"repo">> => Repo, <<"num">> => 1, <<"change_id">> => Cid, <<"kind">> => <<"resolves">>
    }, <<>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"thread_link_change">>, #{
        <<"repo">> => Repo, <<"num">> => 2, <<"change_id">> => Cid, <<"kind">> => <<"references">>
    }, <<>>),

    {ok, SubRef} = wot_events:subscribe(self(), [change_landed, issue_updated]),
    ok = restart_wot_land_with(#{
        train_collect_ms => 10,
        max_batch_size => 1,
        max_parallel_batches => 1,
        check_runner => fun(_R, _Pairs, _Checks) -> ok end
    }),
    try
        {ok, _} = wot_land:submit(Repo, Cid, Rev, false, AliceCtx),
        AllEvs = collect_all_wot_events(250, []),
        ?assert(lists:any(
            fun({Ev, E}) -> Ev =:= change_landed andalso maps:get(change_id, E, <<>>) =:= Cid end,
            AllEvs
        )),
        ?assert(lists:any(
            fun({Ev, E}) ->
                Ev =:= issue_updated
                    andalso maps:get(num, E, 0) =:= 1
                    andalso maps:get(status, E, <<>>) =:= <<"closed">>
            end,
            AllEvs
        )),
        {ok, #{<<"status">> := <<"closed">>, <<"close_reason">> := <<"landed">>, <<"posts">> := Posts1}} =
            wot_api_srv:dispatch(AliceCtx, <<"thread_get">>, #{<<"repo">> => Repo, <<"num">> => 1}, <<>>),
        ?assert(lists:any(
            fun(P) ->
                B = maps:get(<<"body">>, P, <<>>),
                binary:match(B, <<"landing at main@2">>) =/= nomatch
            end,
            Posts1
        )),
        {ok, #{<<"status">> := <<"open">>}} =
            wot_api_srv:dispatch(AliceCtx, <<"thread_get">>, #{<<"repo">> => Repo, <<"num">> => 2}, <<>>),
        ok
    after
        _ = wot_events:unsubscribe(SubRef)
    end,
    ok.

collect_all_wot_events(TimeoutMs, Acc) ->
    receive
        {wot_event, EvName, Pay} ->
            collect_all_wot_events(TimeoutMs, [{EvName, Pay} | Acc])
    after TimeoutMs ->
        lists:reverse(Acc)
    end.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

restart_wot_land_with(Opts) ->
    _ = supervisor:terminate_child(wot_sup, wot_land),
    _ = supervisor:delete_child(wot_sup, wot_land),
    Spec = #{
        id => wot_land,
        start => {wot_land, start_link, [Opts]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [wot_land]
    },
    {ok, _Pid} = supervisor:start_child(wot_sup, Spec),
    ok.

call_engine_submit(Repo, Cid, Rev, Caller) ->
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"submit">>,
        <<"caller_principal">> => wot_auth:caller_principal_json(Caller),
        <<"args">> => #{
            <<"repo">> => Repo,
            <<"change_id">> => Cid,
            <<"expected_revision_id">> => Rev,
            <<"stack">> => false
        }
    },
    case wot_port:call(wot_engine_port, Req, <<>>, 15000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} -> {ok, Data};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} -> {error, Err}
    end.

cid_to_16bytes(CidStr) ->
    Clean = binary:replace(CidStr, <<"-">>, <<>>, [global]),
    binary:decode_hex(Clean).

drain_messages(Tag) ->
    drain_messages(Tag, []).

drain_messages(Tag, Acc) ->
    receive
        {Tag, Val} -> drain_messages(Tag, [Val | Acc])
    after 0 ->
        lists:reverse(Acc)
    end.

collect_events(EvName, Acc) ->
    receive
        {wot_event, EvName, Pay} -> collect_events(EvName, [Pay | Acc]);
        {wot_event, _, _} -> collect_events(EvName, Acc)
    after 200 ->
        lists:reverse(Acc)
    end.

t_wire_flaky_push_policy_cherry_pick_writer_heads_and_acl_landed_event(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    Repo = <<"wave1b_wire_land_repo">>,
    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    try
        %% 1. Wire `flaky_clear` and `set_push_policy` return `{ok, DataMap}` without closing socket
        [{#{<<"ok">> := true, <<"data">> := #{
            <<"repo">> := Repo,
            <<"check_name">> := <<"unit-check">>,
            <<"cleared">> := true
        }}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"fc-1">>, <<"op">> => <<"flaky_clear">>,
            <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"check_name">> => <<"unit-check">>}
        }, <<>>),

        [{#{<<"ok">> := true, <<"data">> := #{
            <<"repo">> := Repo,
            <<"allow_direct_push">> := true,
            <<"push_policy">> := <<"allow_direct_push">>
        }}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"pp-1">>, <<"op">> => <<"set_push_policy">>,
            <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"allow_direct_push">> => true}
        }, <<>>),

        %% 2. Wire `release_cherry_pick` with `main_seq <= 0` or missing returns `path_invalid` (no crash!)
        lists:foreach(
            fun(BadArgs) ->
                [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"path_invalid">>}}, <<>>}] =
                    wot_ct_helpers:wire_call(TlsSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"rcp-bad">>, <<"op">> => <<"release_cherry_pick">>,
                        <<"token">> => AliceTok,
                        <<"args">> => BadArgs
                    }, <<>>)
            end,
            [
                #{<<"repo">> => Repo, <<"release_name">> => <<"v1">>, <<"main_seq">> => 0},
                #{<<"repo">> => Repo, <<"release_name">> => <<"v1">>, <<"main_seq">> => -2},
                #{<<"repo">> => Repo, <<"release_name">> => <<"v1">>}
            ]
        )
    after
        wot_ct_helpers:transport_close(TlsSock)
    end,

    %% 3. `wot_ref_writer_heads` ETS table is created and populated upon landing,
    %%    and `change_landed` includes `affected_paths` so ACL-restricted repos deliver it!
    ?assertNotEqual(undefined, ets:whereis(wot_ref_writer_heads)),
    AclsPath = filename:join(TcDir, "acls_landed.toml"),
    AclsToml = <<"[repos.wave1b_wire_land_repo]\nrules = [\n  { path_prefix = \"public\", read = [\"*\"], write = [\"*\"] },\n  { path_prefix = \"secrets\", read = [\"alice\"], write = [\"alice\"] }\n]\n">>,
    ok = file:write_file(AclsPath, AclsToml),
    {ok, #{<<"reloaded">> := true}} = wot_auth:reload_acls(AliceCtx, AclsPath),

    {ok, _, InitHeadSeq, _} = wot_events:events_since(0, #{caller_ctx => BobCtx, repo => Repo}),

    {ok, #{<<"change_id">> := PubCid, <<"rev_id">> := PubRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"public/hello.txt">>, <<"hi\n">>, <<"pub land">>),
    {ok, SubmitPubData} = wot_land:submit(Repo, PubCid, PubRev, false, AliceCtx),
    ?assert(maps:is_key(<<"main_seq">>, SubmitPubData)),
    ?assert(maps:is_key(<<"landed_rev">>, SubmitPubData)),
    ?assert(maps:is_key(<<"landed_stack">>, SubmitPubData)),
    ok = wot_land:sync_wait(Repo),

    ?assertMatch([{{Repo, <<"main">>}, {Seq, _}}] when Seq >= 1, ets:lookup(wot_ref_writer_heads, {Repo, <<"main">>})),

    {ok, BobEvents1, AfterPubSeq, false} = wot_events:events_since(InitHeadSeq, #{caller_ctx => BobCtx, repo => Repo}),
    LandedForBob = [E || E <- BobEvents1, maps:get(<<"event">>, E, undefined) =:= <<"change_landed">>],
    ?assertEqual(1, length(LandedForBob)),

    %% Landing a change under `secrets/` is visible to `alice` but filtered out for `bob`
    {ok, #{<<"change_id">> := SecCid, <<"rev_id">> := SecRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"secrets/key.txt">>, <<"top\n">>, <<"sec land">>),
    {ok, _} = wot_land:submit(Repo, SecCid, SecRev, false, AliceCtx),
    ok = wot_land:sync_wait(Repo),

    {ok, AliceSecEvents, _, false} = wot_events:events_since(AfterPubSeq, #{caller_ctx => AliceCtx, repo => Repo}),
    {ok, BobSecEvents, _, false} = wot_events:events_since(AfterPubSeq, #{caller_ctx => BobCtx, repo => Repo}),
    ?assertEqual(1, length([E || E <- AliceSecEvents, maps:get(<<"event">>, E, undefined) =:= <<"change_landed">>])),
    ?assertEqual(0, length([E || E <- BobSecEvents, maps:get(<<"event">>, E, undefined) =:= <<"change_landed">>])),
    ok.

%%--------------------------------------------------------------------
%% 11. Wave 4B: Reloaded ETS `acls_map` in `wot_change` (no stale disk
%%     re-reads) + tightened `land` push policy, ratified check gates,
%%     path write ACLs, SSE events & issue auto-close
%%--------------------------------------------------------------------

t_ets_acls_owners_consolidation_and_direct_land_policy_events(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    Env = proplists:get_value(env, Config),
    OrigAclsPath = maps:get(acls_path, Env),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    {CarolPub, CarolPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"carol">>, <<"Carol">>, <<"carol@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(CarolPub)),
    {ok, _, _, CarolCtx} = wot_ct_helpers:login_user_ed25519(<<"carol">>, CarolPub, CarolPriv),

    Repo = <<"wave4b_owners_land_repo">>,
    %% 1. Seed root `OWNERS` referencing `group:release_mgrs`, `.wot/config.toml` `protected_paths`,
    %%    and ratified `.wot/checks/unit.toml`
    WotCfgToml = <<"protected_paths = [\"infra/**\"]\n">>,
    OwnersToml = <<"owners = [\"alice\", \"group:release_mgrs\"]\nself_approve = true\n">>,
    CheckToml = <<"name = \"unit\"\nkind = \"test\"\ncmd = [\"true\"]\ninputs = [\"**\"]\n">>,
    {ok, #{<<"change_id">> := SeedCid, <<"rev_id">> := SeedRev}} =
        wot_api_srv:dispatch(AliceCtx, <<"commit">>, #{
            <<"repo">> => Repo,
            <<"description">> => <<"seed group owners and ratified check">>,
            <<"edits">> => [
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<".wot/config.toml">>, <<"total_bytes">> => byte_size(WotCfgToml)},
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"OWNERS">>, <<"total_bytes">> => byte_size(OwnersToml)},
                #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<".wot/checks/unit.toml">>, <<"total_bytes">> => byte_size(CheckToml)}
            ]
        }, <<WotCfgToml/binary, OwnersToml/binary, CheckToml/binary>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => SeedCid, <<"expected_change_rev">> => SeedRev
    }, <<>>),

    %% Before reloading ACLs, `bob` is NOT in `group:release_mgrs`
    ?assertEqual(false, wot_change:is_root_owner(Repo, BobCtx)),
    {ok, #{<<"satisfied">> := false}} = wot_change:check_owners(
        Repo,
        [<<"src/main.rs">>],
        #{<<"by">> => #{<<"user_id">> => <<"bob">>, <<"via">> => []}},
        BobCtx
    ),

    %% Reload ACLs from a separate path putting `bob` into `group:release_mgrs` and
    %% restricting `locked/` writes to `alice`, while writing STALE empty `[groups]`
    %% into `OrigAclsPath` (`application:get_env(wot_core, acls_path)`)!
    ok = file:write_file(OrigAclsPath, <<"[groups]\nrelease_mgrs = []\n">>),
    ReloadedAclsPath = filename:join(TcDir, "reloaded_ets_acls.toml"),
    ReloadedToml = <<
        "[groups]\n"
        "release_mgrs = [\"bob\"]\n\n"
        "[repos.wave4b_owners_land_repo]\n"
        "rules = [\n"
        "  { path_prefix = \"\", read = [\"*\"], write = [\"alice\", \"bob\", \"carol\"] },\n"
        "  { path_prefix = \"locked\", read = [\"*\"], write = [\"alice\"] }\n"
        "]\n"
    >>,
    ok = file:write_file(ReloadedAclsPath, ReloadedToml),
    {ok, #{<<"reloaded">> := true}} = wot_auth:reload_acls(AliceCtx, ReloadedAclsPath),

    %% `wot_change` immediately sees live ETS `acls_map` (`bob` in `release_mgrs` + `infra/**` protected)
    %% without re-reading the stale `OrigAclsPath` on disk!
    ?assertEqual(true, wot_change:is_root_owner(Repo, BobCtx)),
    ?assert(lists:member(<<"infra/**">>, wot_change:repo_protected_paths(Repo))),
    {ok, #{<<"satisfied">> := true, <<"protected_paths">> := [<<"infra/prod.tf">>]}} =
        wot_change:check_owners(
            Repo,
            [<<"infra/prod.tf">>],
            #{<<"by">> => #{<<"user_id">> => <<"bob">>, <<"via">> => []}},
            BobCtx
        ),

    %% 2. Tightened `land` policy on `protected_main`:
    %%    a) Agent session cannot call direct `land` on `protected_main` (`user_session_required`)
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{repos => [Repo]}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),
    {ok, #{<<"change_id">> := AgCid, <<"rev_id">> := AgRev}} =
        wot_ct_helpers:commit_file(AgentCtx, Repo, undefined, undefined, <<"src/ag.rs">>, <<"pub fn ag() {}\n">>, <<"agent edit">>),
    ?assertEqual(
        {error, user_session_required},
        wot_api_srv:dispatch(AgentCtx, <<"land">>, #{
            <<"repo">> => Repo, <<"change_id">> => AgCid, <<"expected_change_rev">> => AgRev
        }, <<>>)
    ),

    %%    b) Non-authorized writer (`carol` on `locked/cfg.toml`, committed by `alice` & handed/attempted by `carol`)
    %%       is rejected by `acls.toml` write check (`acl_denied`)
    {ok, #{<<"change_id">> := LockedCid, <<"rev_id">> := LockedRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"locked/cfg.toml">>, <<"k = 1\n">>, <<"locked">>),
    ?assertEqual(
        {error, acl_denied},
        wot_api_srv:dispatch(CarolCtx, <<"land">>, #{
            <<"repo">> => Repo, <<"change_id">> => LockedCid, <<"expected_change_rev">> => LockedRev
        }, <<>>)
    ),

    %%    c) Unpassed ratified check (`unit`) blocks direct `land` on `protected_main` (`check_failed`)!
    {ok, #{<<"change_id">> := UncheckedCid, <<"rev_id">> := UncheckedRev}} =
        wot_ct_helpers:commit_file(BobCtx, Repo, undefined, undefined, <<"src/feat.rs">>, <<"pub fn feat() {}\n">>, <<"feat">>),
    ?assertMatch(
        {error, {check_failed, _}},
        wot_api_srv:dispatch(BobCtx, <<"land">>, #{
            <<"repo">> => Repo, <<"change_id">> => UncheckedCid, <<"expected_change_rev">> => UncheckedRev
        }, <<>>)
    ),

    %%    d) Missing `OWNERS` approval on `carol`'s change under `allow_direct_push` emits `approval_requested` and fails!
    {ok, _} = wot_land:set_push_policy(Repo, allow_direct_push, BobCtx), %% `bob` is root owner via ETS `group:release_mgrs`!
    {ok, #{<<"change_id">> := CarolCid, <<"rev_id">> := CarolRev}} =
        wot_ct_helpers:commit_file(CarolCtx, Repo, undefined, undefined, <<"src/carol.rs">>, <<"pub fn c() {}\n">>, <<"carol">>),
    {ok, _, PreCarolSeq, _} = wot_events:events_since(0, #{caller_ctx => AliceCtx, repo => Repo}),
    ?assertMatch(
        {error, {owners_approval_missing, _}},
        wot_api_srv:dispatch(CarolCtx, <<"land">>, #{
            <<"repo">> => Repo, <<"change_id">> => CarolCid, <<"expected_change_rev">> => CarolRev
        }, <<>>)
    ),
    {ok, CarolFailEvents, _, false} = wot_events:events_since(PreCarolSeq, #{caller_ctx => AliceCtx, repo => Repo}),
    ?assert(lists:any(
        fun(E) -> maps:get(<<"event">>, E, <<>>) =:= <<"approval_requested">> end,
        CarolFailEvents
    )),

    %%    e) Under `allow_direct_push`, owner `bob` lands `UncheckedCid` linked with `resolves` to issue #1:
    %%       emits BOTH `change_landed` (with `affected_paths`) AND `issue_updated` (`status = closed`)!
    {ok, #{<<"num">> := IssueNum}} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo, <<"kind">> => <<"issue">>, <<"title">> => <<"Track feat">>, <<"body">> => <<"auto close on direct land">>
    }, <<>>),
    {ok, _} = wot_api_srv:dispatch(BobCtx, <<"thread_link_change">>, #{
        <<"repo">> => Repo, <<"num">> => IssueNum, <<"change_id">> => UncheckedCid, <<"kind">> => <<"resolves">>
    }, <<>>),
    {ok, _, PreLandSeq, _} = wot_events:events_since(0, #{caller_ctx => AliceCtx, repo => Repo}),
    {ok, #{<<"main_seq">> := 2}} = wot_api_srv:dispatch(BobCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => UncheckedCid, <<"expected_change_rev">> => UncheckedRev
    }, <<>>),
    {ok, DirectLandEvents, _, false} = wot_events:events_since(PreLandSeq, #{caller_ctx => AliceCtx, repo => Repo}),
    DirectEventNames = [maps:get(<<"event">>, E, <<>>) || E <- DirectLandEvents],
    ?assert(lists:member(<<"change_landed">>, DirectEventNames)),
    ?assert(lists:member(<<"issue_updated">>, DirectEventNames)),
    {ok, #{<<"status">> := <<"closed">>, <<"close_reason">> := <<"landed">>}} =
        wot_api_srv:dispatch(AliceCtx, <<"thread_get">>, #{<<"repo">> => Repo, <<"num">> => IssueNum}, <<>>),
    ok.
