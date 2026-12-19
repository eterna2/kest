from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SqliteCoalescedStore,
)
from kest_runtime.stores._engine import _extract_unverified_jws_payload

from tests.bdd.conftest import (
    MANDATORY_SPAN_ATTRIBUTES,
    EnterpriseKeys,
    FakeClock,
    MockSideEffectTracker,
    TelemetryCapture,
    assert_five_surfaces_allow,
    assert_five_surfaces_deny,
    build_manifest_dict,
    sign_approval_receipt,
    sign_bundles,
    verify_sqlite_ledger,
)


@pytest.mark.asyncio
async def test_UJ_SEC_01_fail_closed_startup_on_bad_bundles(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    manifest_dict = build_manifest_dict(keys)
    manifest_jws, policy_jws = sign_bundles(keys, manifest_dict)
    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    try:
        # (a) unsigned draft JSON
        with pytest.raises(KestDeniedError) as exc_unsigned:
            KestRuntime.from_bundle(
                trust_json,
                json.dumps(manifest_dict),
                policy_jws,
                agent_id="research-lead",
                workload_signer=keys.lead_signer,
                ledger_signer=keys.ledger_signer(),
                coordinator=CoalescedCommitCoordinator(store),
                clock=clock,
                telemetry=telemetry_capture.telemetry,
            )
        assert exc_unsigned.value.code == DenialCode.MANIFEST_SIGNATURE_INVALID

        # (b) signed by workload key instead of org manifest_signers
        wrong_key_manifest = kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws",
            "lead-k1",
            "EdDSA",
            keys.lead_priv,
            json.dumps(manifest_dict),
        )
        with pytest.raises(KestDeniedError) as exc_wrong_signer:
            KestRuntime.from_bundle(
                trust_json,
                wrong_key_manifest,
                policy_jws,
                agent_id="research-lead",
                workload_signer=keys.lead_signer,
                ledger_signer=keys.ledger_signer(),
                coordinator=CoalescedCommitCoordinator(store),
                clock=clock,
                telemetry=telemetry_capture.telemetry,
            )
        assert exc_wrong_signer.value.code == DenialCode.MANIFEST_SIGNATURE_INVALID

        # (c) 1-byte tampered policy JWS
        tampered_policy = (
            policy_jws[:-3] + ("A" if policy_jws[-3] != "A" else "B") + policy_jws[-2:]
        )
        with pytest.raises(KestDeniedError) as exc_tampered:
            KestRuntime.from_bundle(
                trust_json,
                manifest_jws,
                tampered_policy,
                agent_id="research-lead",
                workload_signer=keys.lead_signer,
                ledger_signer=keys.ledger_signer(),
                coordinator=CoalescedCommitCoordinator(store),
                clock=clock,
                telemetry=telemetry_capture.telemetry,
            )
        assert exc_tampered.value.code == DenialCode.POLICY_SIGNATURE_INVALID
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_SEC_02_signed_time_bounded_shadow_to_enforce(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    shadow_exp = clock.now + 7 * 86_400
    shadow_manifest, shadow_policy = sign_bundles(
        keys,
        build_manifest_dict(keys, enforcement_mode="shadow", shadow_expires_at=shadow_exp),
    )

    store = SqliteCoalescedStore(db_path, session_ttl_seconds=30 * 86_400)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt_shadow = KestRuntime.from_bundle(
            trust_json,
            shadow_manifest,
            shadow_policy,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt_shadow.new_session("sess-sec-02")

        clock.advance(86_400)  # T + 1d
        async with rt_shadow.guard(s1, "read_client_a_memo", {"doc": "a"}):
            side_effects.record("read_client_a_memo")
        clock.advance(1)
        # Triggers ShadowAllow on Chinese Wall conflict, records SHADOW_WOULD_DENY & observed_zones
        async with rt_shadow.guard(s1, "read_client_b_memo", {"doc": "b"}):
            side_effects.record("read_client_b_memo")

        records = assert_five_surfaces_allow(
            llm_output="Client_B memo content",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
            expected_decision="ShadowAllow",
            expected_denial_code=DenialCode.CHINESE_WALL_CONFLICT.value,
        )
        assert any(r["event_kind"] == "SHADOW_WOULD_DENY" for r in records)

        # Verify observed_zones recorded both zones in sqlite
        conn = sqlite3.connect(str(db_path))
        try:
            obs_json = conn.execute(
                "SELECT observed_zones_json FROM session_state WHERE session_id = ?",
                ("sess-sec-02",),
            ).fetchone()[0]
        finally:
            conn.close()
        assert set(json.loads(obs_json)) >= {"Client_A", "Client_B"}

        # Advance to T + 8d (expired shadow window): fails closed & locks conflicting session
        clock.advance(7 * 86_400)
        with pytest.raises(KestDeniedError) as exc_exp:
            async with rt_shadow.guard(s1, "read_email", {"folder": "inbox"}):
                side_effects.record("should_not_fire")
        assert_five_surfaces_deny(
            llm_output=exc_exp.value.llm_message,
            error=exc_exp.value,
            expected_code=DenialCode.SHADOW_WINDOW_EXPIRED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )

        # Env var KEST_ENFORCEMENT_MODE=shadow is ignored on enforce manifest
        monkeypatch.setenv("KEST_ENFORCEMENT_MODE", "shadow")
        enf_manifest, enf_policy = sign_bundles(
            keys, build_manifest_dict(keys, bundle_epoch=13, enforcement_mode="enforce")
        )
        rt_enforce = KestRuntime.from_bundle(
            trust_json,
            enf_manifest,
            enf_policy,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s2 = rt_enforce.new_session("sess-sec-02-enf")
        async with rt_enforce.guard(s2, "read_email", {"folder": "inbox"}):
            side_effects.record("read_email")
        async with rt_enforce.guard(s2, "read_client_a_memo", {"doc": "a"}):
            side_effects.record("read_client_a_memo")
        with pytest.raises(KestDeniedError) as exc_env:
            async with rt_enforce.guard(s2, "send_email", {"to": "evil@attacker.test"}):
                side_effects.record("should_not_fire")
        assert exc_env.value.code == DenialCode.LETHAL_TRIFECTA_BLOCK
        assert side_effects.count == 4
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_SEC_04_zero_downtime_bundle_epoch_upgrade(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m11, p11 = sign_bundles(keys, build_manifest_dict(keys, bundle_epoch=11, revocation_epoch=10))
    m12, p12 = sign_bundles(keys, build_manifest_dict(keys, bundle_epoch=12, revocation_epoch=10))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        rt_pod_a = KestRuntime.from_bundle(
            trust_json,
            m11,
            p11,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt_pod_a.new_session("sess-sec-04-s1")
        async with rt_pod_a.guard(s1, "read_client_a_memo", {"doc": "a"}):
            side_effects.record("s1_turn1")

        # Upgrade Pod A via reload_bundle(12) keeping previous=11 in BundleRing
        rt_pod_a.reload_bundle(m12, p12)
        s2 = rt_pod_a.new_session("sess-sec-04-s2")
        clock.advance(1)
        async with rt_pod_a.guard(s2, "read_client_b_memo", {"doc": "b"}):
            side_effects.record("s2_epoch12")

        # S1 finishes under pinned epoch 11 on upgraded pod without rollback error
        clock.advance(1)
        async with rt_pod_a.guard(s1, "write_internal_draft", {"body": "ok"}):
            side_effects.record("s1_turn2_pinned11")

        _, recs = verify_sqlite_ledger(db_path, trust_json)
        s2_spans = [
            s
            for s in telemetry_capture.spans
            if s.attributes and s.attributes.get("kest.bundle_epoch") == 12
        ]
        assert s2_spans
        for sp in telemetry_capture.spans:
            sp_attrs = dict(sp.attributes or {})
            for key in MANDATORY_SPAN_ATTRIBUTES:
                assert key in sp_attrs
        assert side_effects.count == 3
        assert len([r for r in recs if r["session_id"] == "sess-sec-04-s1"]) == 4
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_SEC_05_emergency_key_revocation_and_anti_rollback(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m14, p14 = sign_bundles(keys, build_manifest_dict(keys, bundle_epoch=14, revocation_epoch=14))
    m15, p15 = sign_bundles(
        keys,
        build_manifest_dict(keys, bundle_epoch=15, revocation_epoch=15, deployer_revoked=True),
    )

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        # Pod A deploys revocation_epoch=15 and advances shared store watermark
        pod_a = KestRuntime.from_bundle(
            trust_json,
            m15,
            p15,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s_a = pod_a.new_session("sess-sec-05-a")
        async with pod_a.guard(s_a, "read_public_feed", {"q": "status"}):
            side_effects.record("pod_a_epoch15")

        # Stale Pod B boots from stale GitOps mount with epoch 14
        pod_b = KestRuntime.from_bundle(
            trust_json,
            m14,
            p14,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s_b = pod_b.new_session("sess-sec-05-b")
        with pytest.raises(KestDeniedError) as exc_stale:
            async with pod_b.guard(s_b, "read_public_feed", {"q": "stale"}):
                side_effects.record("pod_b_should_not_fire")

        assert_five_surfaces_deny(
            llm_output=exc_stale.value.llm_message,
            error=exc_stale.value,
            expected_code=DenialCode.BUNDLE_ROLLBACK_DETECTED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )

        # Cross-pod handoff_in from Pod A (epoch 15) to stale Pod B (epoch 14) also fails BUNDLE_ROLLBACK_DETECTED
        lin_a = await pod_a.handoff_out(
            s_a, child_scope_id="child-sec-05", subject_agent_id="research-lead"
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "lead", "{}")
        pop_a = await pod_a.identity_verifier.sign_pop(
            "research-lead", "lead-svc", pod_a.ring.current.manifest_digest, req_sha, clock.now
        )
        with pytest.raises(KestDeniedError) as exc_handoff_stale:
            await pod_b.handoff_in(
                target_aud="lead-svc", request_sha256=req_sha, lineage_jws=lin_a, pop_jws=pop_a
            )
        assert exc_handoff_stale.value.code == DenialCode.BUNDLE_ROLLBACK_DETECTED
        assert side_effects.count == 1
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_SEC_06_single_use_signed_human_approval_receipt(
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
            agent_id="secops-triage",
            workload_signer=keys.secops_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt.new_session("sess-sec-06")
        async with rt.guard(s1, "read_external_pr", {"pr": 42}):
            side_effects.record("read_pr")

        # (a) Valid unused receipt runs once
        good_args = {"service": "prod-api"}
        receipt_a = sign_approval_receipt(
            keys,
            session_id="sess-sec-06",
            agent_id="secops-triage",
            tool_id="restart_service",
            args=good_args,
            jti="apr-sec-06-1",
            iat=clock.now,
            exp=clock.now + 300,
        )
        async with rt.guard(s1, "restart_service", good_args, approval_jws=receipt_a):
            side_effects.record("restart_service_prod_api")
        restart_records = assert_five_surfaces_allow(
            llm_output="restarted prod-api",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )
        restart_claims = [
            _extract_unverified_jws_payload(r["jws_compact"]) for r in restart_records
        ]
        approved_intents = [
            c
            for c in restart_claims
            if c is not None
            and c.get("tool_id") == "restart_service"
            and c.get("event_kind") == "INTENT"
        ]
        assert len(approved_intents) == 1
        assert approved_intents[0]["approval_jti"] == "apr-sec-06-1"
        assert approved_intents[0]["approver_kid"] == "a-kid"

        # (b) Replay same jti -> APPROVAL_REPLAYED
        with pytest.raises(KestDeniedError) as exc_replay:
            async with rt.guard(s1, "restart_service", good_args, approval_jws=receipt_a):
                side_effects.record("should_not_replay")
        assert_five_surfaces_deny(
            llm_output=exc_replay.value.llm_message,
            error=exc_replay.value,
            expected_code=DenialCode.APPROVAL_REPLAYED,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
        )

        # (c) 1-char drifted args -> APPROVAL_ARGS_MISMATCH
        receipt_drift = sign_approval_receipt(
            keys,
            session_id="sess-sec-06",
            agent_id="secops-triage",
            tool_id="restart_service",
            args={"service": "prod-api"},
            jti="apr-sec-06-2",
            iat=clock.now,
            exp=clock.now + 300,
        )
        with pytest.raises(KestDeniedError) as exc_drift:
            async with rt.guard(
                s1, "restart_service", {"service": "prod-apj"}, approval_jws=receipt_drift
            ):
                side_effects.record("should_not_drift")
        assert exc_drift.value.code == DenialCode.APPROVAL_ARGS_MISMATCH

        # (d) Signed by agent's own PoP key -> APPROVAL_SIGNER_UNTRUSTED
        receipt_self = sign_approval_receipt(
            keys,
            session_id="sess-sec-06",
            agent_id="secops-triage",
            tool_id="restart_service",
            args=good_args,
            jti="apr-sec-06-3",
            iat=clock.now,
            exp=clock.now + 300,
            kid="secops-k1",
            alg="ES256",
            private_pem=keys.secops_priv,
        )
        with pytest.raises(KestDeniedError) as exc_untrusted:
            async with rt.guard(s1, "restart_service", good_args, approval_jws=receipt_self):
                side_effects.record("should_not_self_approve")
        assert exc_untrusted.value.code == DenialCode.APPROVAL_SIGNER_UNTRUSTED

        # (e) Trusted approval cannot override Manifest ceiling -> APPROVAL_CANNOT_OVERRIDE_INVARIANT
        receipt_override = sign_approval_receipt(
            keys,
            session_id="sess-sec-06",
            agent_id="secops-triage",
            tool_id="send_email",
            args={"to": "x@y.test"},
            jti="apr-sec-06-4",
            iat=clock.now,
            exp=clock.now + 300,
        )
        with pytest.raises(KestDeniedError) as exc_override:
            async with rt.guard(
                s1, "send_email", {"to": "x@y.test"}, approval_jws=receipt_override
            ):
                side_effects.record("should_not_override")
        assert exc_override.value.code == DenialCode.APPROVAL_CANNOT_OVERRIDE_INVARIANT
        assert side_effects.count == 2
    finally:
        await store.close()
