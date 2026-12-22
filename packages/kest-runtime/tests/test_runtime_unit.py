from __future__ import annotations

import hashlib
import json
from typing import Any

import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    BundleRing,
    CoalescedCommitCoordinator,
    ExecutionPermit,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    PermitState,
    SignerConfig,
    ToolSpec,
    get_active_permit,
)
from kest_runtime._internal_io import _KEST_INTERNAL_IO, internal_io_scope
from kest_runtime.coordinator import parse_bundle_metadata
from kest_runtime.errors import parse_kernel_value_error
from kest_runtime.identity.pop import LocalKeyPopVerifier
from kest_runtime.otel import KestTelemetry
from kest_runtime.permit import active_permit_scope
from kest_runtime.stores._engine import _extract_unverified_jws_payload
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

CEDAR_SCHEMA = """namespace Kest {
  type Session = {
    is_locked: Bool,
    taints: Set<String>,
  };
  entity Agent = {
    agent_id: String,
  };
  entity Tool = {
    tool_id: String,
    egress_class: String,
    mutation_class: String,
    zone_id: String,
    coi_group: String,
  };
  action "ToolCall" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      session: Session,
      has_valid_approval: Bool,
    }
  };
  action "HandoffOut" appliesTo {
    principal: [Agent],
    resource: [Agent],
    context: {
      session: Session,
      remaining_depth: Long,
    }
  };
}
"""
SCHEMA_SHA = hashlib.sha256(CEDAR_SCHEMA.encode("utf-8")).hexdigest()


def _make_signed_env(
    *,
    bundle_epoch: int = 10,
    revocation_epoch: int = 10,
    enforcement_mode: str = "enforce",
    shadow_expires_at: int | None = None,
    rev_priv_override: tuple[str, dict[str, Any], str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub_json = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    if rev_priv_override is not None:
        m_priv, m_pub, p_priv, p_pub = rev_priv_override
    else:
        m_pub = json.loads(m_pub_json)
        p_pub = json.loads(p_pub_json)

    trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "unit-bundle",
            "manifest_signers": [
                {"kid": "m1", "alg": "EdDSA", "jwk": m_pub, "not_after": 2_000_000_000}
            ],
            "policy_signers": [
                {"kid": "p1", "alg": "EdDSA", "jwk": p_pub, "not_after": 2_000_000_000}
            ],
            "approval_signers": [
                {
                    "kid": "a1",
                    "alg": "ES256",
                    "jwk": json.loads(a_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
            "ledger_verifiers": [
                {
                    "kid": "l1",
                    "issuer_id": "unit-svc",
                    "alg": "EdDSA",
                    "jwk": json.loads(l_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
        }
    )
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": 1_800_000_000,
        "coi_groups": {"clients": ["Client_A", "Client_B"]},
        "quarantine_schemas": {},
        "tool_registry": {
            "read_pub": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "crm_a": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "send_ext": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "agent-a": {
                "identities": [
                    {
                        "kid": "w1",
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub_json),
                        "not_after": 2_000_000_000,
                    }
                ],
                "enforcement_mode": enforcement_mode,
                "shadow_expires_at": shadow_expires_at,
                "allowed_tools": ["read_pub", "crm_a", "send_ext"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            }
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": 1_800_000_000,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-all-safe") permit(principal, action == Kest::Action::"ToolCall", resource);\n'
            '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    return {
        "trust": trust_json,
        "a_priv": _a_priv,
        "m_priv": m_priv,
        "m_pub": m_pub,
        "p_priv": p_priv,
        "p_pub": p_pub,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "manifest": manifest,
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "l_signer": SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="unit-svc"
        ),
    }


def test_errors_and_internal_io_scope() -> None:
    code, msg = parse_kernel_value_error(ValueError("CHINESE_WALL_CONFLICT: group locked"))
    assert code == DenialCode.CHINESE_WALL_CONFLICT
    assert msg == "group locked"

    fallback_code, raw = parse_kernel_value_error(
        ValueError("unrecognized message"), fallback=DenialCode.POLICY_SIGNATURE_INVALID
    )
    assert fallback_code == DenialCode.POLICY_SIGNATURE_INVALID
    assert raw == "unrecognized message"

    err = KestDeniedError(DenialCode.SESSION_LOCKED, "e1", "0" * 32, "detail")
    assert err.llm_message == "CAPABILITY_UNAVAILABLE"

    assert _KEST_INTERNAL_IO.get() is False
    with internal_io_scope():
        assert _KEST_INTERNAL_IO.get() is True
    assert _KEST_INTERNAL_IO.get() is False


@pytest.mark.asyncio
async def test_execution_permit_lifecycle_and_telemetry() -> None:
    env = _make_signed_env()
    exp = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exp))
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(tracer_provider=tp, meter_provider=mp)

    store = InMemoryCoalescedStore()
    rt = KestRuntime.from_bundle(
        str(env["trust"]),
        str(env["m_jws"]),
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        clock=lambda: 1_700_000_000,
        telemetry=tel,
    )
    assert get_active_permit() is None

    s = rt.new_session("s-unit-1")
    tools = [ToolSpec("read_pub"), ToolSpec("unknown_tool"), ToolSpec("crm_a")]
    frozen = rt.freeze_initial_tools(s, tools)
    assert [t.name for t in frozen] == ["read_pub", "crm_a"]
    # Second call preserves frozen Turn-1 list even if new tools passed
    assert rt.freeze_initial_tools(s, [ToolSpec("send_ext")]) == frozen

    async with rt.guard(s, "crm_a", {"x": 1}) as permit:
        assert get_active_permit() is permit
        assert permit.is_active_issued()
        assert permit.state == PermitState.ISSUED
        with pytest.raises(KestDeniedError):
            permit.mark_intent_flushed("wrong-entry-id")
        permit.transition_dispatching()
        assert permit.state.value == PermitState.DISPATCHING.value
        with pytest.raises(KestDeniedError):
            permit.transition_dispatching()
    assert permit.state.value == PermitState.RETIRED.value
    assert get_active_permit() is None

    # Standalone permit without attached inspector raises RuntimeError if inspect_response called
    bare = ExecutionPermit(permit.spec, permit.entry_id, permit.trace_id)
    bare.mark_intent_flushed(permit.entry_id)
    with pytest.raises(RuntimeError):
        await bare.inspect_response(b"{}")

    # Active scope binds contextvar cleanly
    with active_permit_scope(permit):
        assert get_active_permit() is permit

    # Verify OTel spans and all 6 metrics recorded
    assert len(exp.get_finished_spans()) >= 2
    metrics_data = mr.get_metrics_data()
    metric_names = {
        m.name
        for rm in (metrics_data.resource_metrics if metrics_data else ())
        for sm in rm.scope_metrics
        for m in sm.metrics
    }
    assert {
        "kest_kernel_eval_duration_ms",
        "kest_store_commit_duration_ms",
        "kest_decisions_total",
        "kest_bundle_epoch_current",
    }.issubset(metric_names)
    entries = await store.read_session_entries("s-unit-1", limit=1)
    assert len(entries) == 1
    assert await store.get_epoch_watermarks() == (10, 10)
    await store.close()
    tp.shutdown()
    mp.shutdown()


@pytest.mark.asyncio
async def test_bundle_ring_rotation_eviction_and_pop_verifier() -> None:
    env1 = _make_signed_env(bundle_epoch=10, revocation_epoch=10)
    m2 = dict(env1["manifest"])
    m2["bundle_epoch"] = 11
    m2["revocation_epoch"] = 10
    m2_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env1["m_priv"]), json.dumps(m2)
    )
    p2_payload = {
        "schema_version": "2.0",
        "bundle_epoch": 11,
        "revocation_epoch": 10,
        "exp": 1_800_000_000,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-all") permit(principal, action == Kest::Action::"ToolCall", resource);\n'
            '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    p2_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", str(env1["p_priv"]), json.dumps(p2_payload)
    )

    b1 = kest_kernel.CompiledBundle.from_bundles(
        str(env1["trust"]), str(env1["m_jws"]), str(env1["p_jws"]), 1_700_000_000
    )
    b2 = kest_kernel.CompiledBundle.from_bundles(str(env1["trust"]), m2_jws, p2_jws, 1_700_000_000)
    ring = BundleRing(
        str(env1["trust"]),
        b1,
        parse_bundle_metadata(str(env1["m_jws"])),
    )
    ring.rotate(b2, parse_bundle_metadata(m2_jws))
    assert ring.select_for_digest(b1.manifest_digest) is not None
    assert ring.select_for_digest(b2.manifest_digest) is not None
    assert ring.select_for_digest("missing") is None

    # Revocation bump evicts previous slot immediately
    m3 = dict(env1["manifest"])
    m3["bundle_epoch"] = 12
    m3["revocation_epoch"] = 12
    m3_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env1["m_priv"]), json.dumps(m3)
    )
    p3_payload = dict(p2_payload, bundle_epoch=12, revocation_epoch=12)
    p3_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", str(env1["p_priv"]), json.dumps(p3_payload)
    )
    b3 = kest_kernel.CompiledBundle.from_bundles(str(env1["trust"]), m3_jws, p3_jws, 1_700_000_000)
    ring.rotate(b3, parse_bundle_metadata(m3_jws))
    assert ring.previous is None
    assert ring.select_for_digest(b2.manifest_digest) is None

    # Unverified payload helper rejects malformed JWS cleanly
    assert _extract_unverified_jws_payload("bad") is None
    assert _extract_unverified_jws_payload("a.!!!.c") is None

    # LocalKeyPopVerifier produces valid verifiable claims
    verifier = LocalKeyPopVerifier(env1["w_signer"], ttl_seconds=90)
    pop = await verifier.sign_pop("agent-a", "svc", b3.manifest_digest, "0" * 64, 1_700_000_000)
    claims = _extract_unverified_jws_payload(pop)
    assert claims is not None
    assert claims["exp"] == 1_700_000_090
    assert claims["agent_id"] == "agent-a"

    # Reload bundle with bad JWS fails closed
    store = InMemoryCoalescedStore()
    rt = KestRuntime.from_bundle(
        str(env1["trust"]),
        m2_jws,
        p2_jws,
        agent_id="agent-a",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        previous_manifest_jws=str(env1["m_jws"]),
        previous_policy_jws=str(env1["p_jws"]),
        clock=lambda: 1_700_000_000,
    )
    assert rt.ring.previous is not None
    with pytest.raises(KestDeniedError):
        rt.reload_bundle("not-a-jws", p3_jws)
    rt.reload_bundle(m3_jws, p3_jws)
    assert rt.ring.current.bundle_epoch == 12
    assert rt.ring.previous is None

    # Exercise handoff_out -> handoff_in -> result_return + watermark updates on InMemoryCoalescedStore
    s_parent = rt.new_session("s-mem-handoff")
    await store.update_epoch_watermarks(12, 12, 1_700_000_000)
    lin_jws = await rt.handoff_out(s_parent, child_scope_id="child-1", subject_agent_id="agent-a")
    pop_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
    pop_ok = await rt.identity_verifier.sign_pop(
        "agent-a", "svc-a", rt.ring.current.manifest_digest, pop_sha, 1_700_000_000
    )
    s_child = await rt.handoff_in(
        target_aud="svc-a",
        request_sha256=pop_sha,
        lineage_jws=lin_jws,
        pop_jws=pop_ok,
    )
    await rt.result_return(s_child, parent_scope_id="root", payload={"ok": True})
    # Missing manifest digest triggers BUNDLE_ROLLBACK_DETECTED on reload from old manifest
    with pytest.raises(KestDeniedError) as exc_roll:
        KestRuntime.from_bundle(
            str(env1["trust"]),
            "bad-manifest",
            p3_jws,
            agent_id="agent-a",
            workload_signer=env1["w_signer"],
            ledger_signer=env1["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_000,
        )
    assert exc_roll.value.code == DenialCode.MANIFEST_SIGNATURE_INVALID

    # Half-specified previous_* args fail closed
    with pytest.raises(KestDeniedError) as exc_half:
        KestRuntime.from_bundle(
            str(env1["trust"]),
            m3_jws,
            p3_jws,
            agent_id="agent-a",
            workload_signer=env1["w_signer"],
            ledger_signer=env1["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            previous_manifest_jws=m2_jws,
            clock=lambda: 1_700_000_000,
        )
    assert exc_half.value.code == DenialCode.BUNDLE_ROLLBACK_DETECTED

    # previous bundle failing agent charter validation raises KestDeniedError
    m_no_agent = dict(env1["manifest"])
    m_no_agent["agents"] = {"other-agent": m_no_agent["agents"]["agent-a"]}
    m_no_agent_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env1["m_priv"]), json.dumps(m_no_agent)
    )
    with pytest.raises(KestDeniedError):
        KestRuntime.from_bundle(
            str(env1["trust"]),
            m2_jws,
            p2_jws,
            agent_id="agent-a",
            workload_signer=env1["w_signer"],
            ledger_signer=env1["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            previous_manifest_jws=m_no_agent_jws,
            previous_policy_jws=str(env1["p_jws"]),
            clock=lambda: 1_700_000_000,
        )

    # BundleRing.rotate rejects 1-epoch backward rotation (e.g., 12 -> 11)
    with pytest.raises(KestDeniedError) as exc_rot_back:
        ring.rotate(b2, parse_bundle_metadata(m2_jws))
    assert exc_rot_back.value.code == DenialCode.BUNDLE_ROLLBACK_DETECTED

    # Multi-hop cross-service HandoffIn (parent_scope_id != "root") on fresh downstream store +
    # atomic ResultReturn quarantine cap enforcement inside BEGIN IMMEDIATE + store error wrapping
    import asyncio
    import copy

    m_multi = copy.deepcopy(env1["manifest"])
    m_multi["bundle_epoch"] = 13
    m_multi["revocation_epoch"] = 12
    m_multi["quarantine_schemas"] = {
        "q_v1": {
            "type": "object",
            "additionalProperties": False,
            "required": ["ok"],
            "properties": {"ok": {"type": "boolean"}},
        }
    }
    m_multi["agents"]["agent-a"]["max_depth"] = 2
    m_multi["agents"]["agent-a"]["allowed_quarantine_schemas"] = ["q_v1"]
    m_multi["agents"]["agent-a"]["max_quarantined_returns_per_session"] = 1
    m_multi["agents"]["agent-a"]["max_quarantined_return_bytes"] = 256
    agent_q = copy.deepcopy(m_multi["agents"]["agent-a"])
    agent_q["allowed_egress_classes"] = ["none"]
    agent_q["max_depth"] = 0
    m_multi["agents"]["agent-q"] = agent_q
    m_multi_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env1["m_priv"]), json.dumps(m_multi)
    )
    p_multi_payload = dict(p3_payload, bundle_epoch=13, revocation_epoch=12)
    p_multi_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws",
        "p1",
        "EdDSA",
        str(env1["p_priv"]),
        json.dumps(p_multi_payload),
    )

    store_shared = InMemoryCoalescedStore()
    rt_shared = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-a",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=CoalescedCommitCoordinator(store_shared),
        clock=lambda: 1_700_000_000,
    )
    s_root = rt_shared.new_session("s-multihop")
    lin_1 = await rt_shared.handoff_out(s_root, child_scope_id="hop-1", subject_agent_id="agent-a")
    pop_1 = await rt_shared.identity_verifier.sign_pop(
        "agent-a", "svc", rt_shared.ring.current.manifest_digest, pop_sha, 1_700_000_000
    )
    s_hop1 = await rt_shared.handoff_in(
        target_aud="svc", request_sha256=pop_sha, lineage_jws=lin_1, pop_jws=pop_1
    )
    lin_2 = await rt_shared.handoff_out(s_hop1, child_scope_id="hop-2", subject_agent_id="agent-a")

    # Downstream pod with fresh empty store accepts hop-2 whose parent_scope_id="hop-1" != "root"
    store_downstream = InMemoryCoalescedStore()
    rt_downstream = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-a",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=CoalescedCommitCoordinator(store_downstream),
        clock=lambda: 1_700_000_000,
    )
    pop_2 = await rt_shared.identity_verifier.sign_pop(
        "agent-a", "svc", rt_shared.ring.current.manifest_digest, pop_sha, 1_700_000_000
    )
    s_hop2 = await rt_downstream.handoff_in(
        target_aud="svc", request_sha256=pop_sha, lineage_jws=lin_2, pop_jws=pop_2
    )
    assert s_hop2.scope_id == "hop-2"

    # Concurrent ResultReturn against shared store forces Step 1 TOCTOU (both see count=0 & eval Allow),
    # and BEGIN IMMEDIATE in Step 3 allows only 1 while denying the second with UPWARD_TAINT_REJECTED.
    barrier = asyncio.Barrier(2)
    arm_barrier = False

    class RacyReturnStore(InMemoryCoalescedStore):
        async def get_snapshot(
            self,
            session_id: str,
            scope_id: str,
            now_utc: int,
            session_ttl_seconds: int | None = None,
            allow_unseen_handoff: bool = False,
        ) -> Any:
            snap = await super().get_snapshot(
                session_id,
                scope_id,
                now_utc,
                session_ttl_seconds=session_ttl_seconds,
                allow_unseen_handoff=allow_unseen_handoff,
            )
            if (
                arm_barrier
                and scope_id == "hop-1"
                and snap is not None
                and snap.quarantined_returns == 0
            ):
                await asyncio.wait_for(barrier.wait(), timeout=2.0)
            return snap

    rt_racy = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-a",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=CoalescedCommitCoordinator(RacyReturnStore()),
        clock=lambda: 1_700_000_000,
    )
    rt_racy_q = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-q",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=rt_racy.coordinator,
        clock=lambda: 1_700_000_000,
    )
    sr0 = rt_racy.new_session("s-racy-ret")
    lin_r1 = await rt_racy.handoff_out(sr0, child_scope_id="hop-1", subject_agent_id="agent-q")
    pop_r1 = await rt_racy.identity_verifier.sign_pop(
        "agent-a", "svc", rt_racy.ring.current.manifest_digest, pop_sha, 1_700_000_000
    )
    sr_hop1 = await rt_racy_q.handoff_in(
        target_aud="svc", request_sha256=pop_sha, lineage_jws=lin_r1, pop_jws=pop_r1
    )
    arm_barrier = True

    async def _try_ret() -> str:
        try:
            await rt_racy_q.result_return(
                sr_hop1,
                parent_scope_id="root",
                quarantine_schema_id="q_v1",
                payload={"ok": True},
            )
            return "ALLOW"
        except KestDeniedError as exc:
            return exc.code.value

    ret_outcomes = await asyncio.gather(_try_ret(), _try_ret())
    assert sorted(ret_outcomes) == ["ALLOW", "UPWARD_TAINT_REJECTED"]

    # ResultReturn translates store write failure into LEDGER_WRITE_FAILED
    class FailingReturnStore(InMemoryCoalescedStore):
        async def commit_handoff_or_return(self, *args: Any, **kwargs: Any) -> Any:
            if kwargs.get("action_kind") == "ResultReturn":
                raise OSError("disk full on result return")
            return await super().commit_handoff_or_return(*args, **kwargs)

    err_store = FailingReturnStore()
    rt_err = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-a",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=CoalescedCommitCoordinator(err_store),
        clock=lambda: 1_700_000_000,
    )
    rt_err_q = KestRuntime.from_bundle(
        str(env1["trust"]),
        m_multi_jws,
        p_multi_jws,
        agent_id="agent-q",
        workload_signer=env1["w_signer"],
        ledger_signer=env1["l_signer"],
        coordinator=rt_err.coordinator,
        clock=lambda: 1_700_000_000,
    )
    s_ep = rt_err.new_session("s-ret-err")
    lin_ep = await rt_err.handoff_out(s_ep, child_scope_id="c-ep", subject_agent_id="agent-q")
    pop_ep = await rt_err.identity_verifier.sign_pop(
        "agent-a", "svc", rt_err.ring.current.manifest_digest, pop_sha, 1_700_000_000
    )
    s_ec = await rt_err_q.handoff_in(
        target_aud="svc", request_sha256=pop_sha, lineage_jws=lin_ep, pop_jws=pop_ep
    )
    with pytest.raises(KestDeniedError) as exc_rr_io:
        await rt_err_q.result_return(
            s_ec, parent_scope_id="root", quarantine_schema_id="q_v1", payload={"ok": True}
        )
    assert exc_rr_io.value.code == DenialCode.LEDGER_WRITE_FAILED


@pytest.mark.asyncio
async def test_runtime_clock_forwarding_backend_metrics_and_scrub() -> None:
    from kest_runtime.stores._engine import (
        check_optional_row_cap_pure,
        check_unseen_session_admission_pure,
        hydrate_new_stored_session_pure,
        plan_expired_lease_recovery_pure,
    )
    from kest_runtime.stores._scrub import scrub_store_error
    from kest_runtime.stores.base import InflightIntentRecord, SessionSnapshotData

    # 1. Credential scrubbing for PostgreSQL DSNs and libpq keys
    raw = (
        "connect failed postgres://admin:s3cr3t@db.example:5432/kest?sslmode=require#frag "
        "postgresql://u:pw@h/d password='secret_pw' passfile=/tmp/.pgpass "
        "sslpassword=tls_pw sslkey=/etc/client.key"
    )
    scrubbed = scrub_store_error(raw)
    for leaked in ("s3cr3t", "secret_pw", "/tmp/.pgpass", "tls_pw", "/etc/client.key", "u:pw"):
        assert leaked not in scrubbed
    assert "postgres://***@" in scrubbed
    assert "postgresql://***@" in scrubbed

    # 2. Pure _engine.py helpers
    check_optional_row_cap_pure(999, None, entry_id="e1", trace_id="t1", detail="cap")
    with pytest.raises(KestDeniedError) as exc_cap:
        check_optional_row_cap_pure(5, 5, entry_id="e1", trace_id="t1", detail="cap hit")
    assert exc_cap.value.code == DenialCode.LEDGER_WRITE_FAILED

    with pytest.raises(KestDeniedError) as exc_tomb:
        check_unseen_session_admission_pure(
            "sess-1700000000-" + "a" * 32,
            1_700_000_010,
            is_tombstoned=True,
            max_pruned_created_utc=0,
            session_ttl_seconds=3600,
            allow_unseen_handoff=False,
            entry_id="e1",
            trace_id="t1",
        )
    assert exc_tomb.value.code == DenialCode.SESSION_LOCKED

    snap = SessionSnapshotData(
        local_agent_id="agent-a",
        session_id="s-pure",
        scope_id="root",
        tip_hash="0" * 64,
        state_version=0,
        pinned_manifest_digest="m" * 64,
        pinned_policy_digest="p" * 64,
        pinned_bundle_epoch=1,
        is_locked=False,
        scope_taints={},
        scope_parents={},
        scope_limits={},
        coi_locks={},
        observed_zones=[],
        quarantined_returns=0,
        quarantined_return_bytes=0,
        max_bundle_epoch=1,
        max_revocation_epoch=1,
    )
    st, uh, lh = hydrate_new_stored_session_pure(
        snap,
        session_ttl_seconds=3600,
        now_utc=1_700_000_000,
        unpersisted_head=("r" * 64, 2, "t" * 64),
        ledger_head=(0, None),
        only_handoff_denies=False,
        root_hash=None,
        entry_id="e1",
        trace_id="t1",
    )
    assert st.next_seq == 2 and st.root_hash == "r" * 64 and uh is not None and lh == (0, None)

    env = _make_signed_env()
    l_signer = env["l_signer"]

    def _dummy_signer(inp: Any) -> str:
        return kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws",
            l_signer.kid,
            l_signer.alg,
            l_signer.private_pkcs8_pem,
            json.dumps(
                {
                    "schema_version": "2.0",
                    "issuer_id": l_signer.issuer_id,
                    "kid": l_signer.kid,
                    "entry_id": inp.entry_id,
                    "session_id": inp.session_id,
                    "scope_id": inp.scope_id,
                    "seq": inp.seq,
                    "parent_hashes": list(inp.parent_hashes),
                    "event_kind": inp.event_kind,
                    "action_kind": inp.action_kind,
                    "denial_code": inp.denial_code,
                    "tool_id": inp.tool_id,
                    "zone_id": inp.zone_id,
                    "bundle_epoch": inp.bundle_epoch,
                    "manifest_digest": inp.manifest_digest,
                    "enforcement_mode": inp.enforcement_mode,
                    "matched_cedar_rule_ids": list(inp.matched_cedar_rule_ids),
                    "payload_sha256": inp.payload_sha256,
                    "created_at_utc": inp.created_at_utc,
                }
            ),
        )

    expired = InflightIntentRecord(
        entry_id="ent-expired",
        session_id="s-pure",
        scope_id="root",
        worker_instance_id="w1",
        lease_expires_at_utc=1_700_000_000,
        tool_id="crm_a",
        payload_sha256="a" * 64,
        worst_taints=["sensitive_data"],
        worst_zones=["Client_A"],
        created_at_utc=1_699_999_900,
    )
    active, to_del, indets = plan_expired_lease_recovery_pure(
        st,
        [expired],
        _dummy_signer,
        now_utc=1_700_000_005,
        zone_to_coi={"Client_A": "clients"},
    )
    assert active == [] and to_del == ["ent-expired"] and len(indets) == 1
    assert indets[0].event_kind == "INDETERMINATE"
    assert "sensitive_data" in st.scope_taints["root"]
    assert st.coi_locks["clients"] == "Client_A"

    # 3. KestRuntime forwards clock=None by default and explicit clock when passed
    recorded_clocks: list[Any] = []
    epoch_calls = 0

    class RecordingStore(InMemoryCoalescedStore):
        backend_name = "memory"

        def configure_identity(
            self,
            agent_id: str,
            worker_instance_id: str | None = None,
            clock: Any = None,
        ) -> None:
            _ = (agent_id, worker_instance_id)
            recorded_clocks.append(clock)

        async def get_epoch_watermarks(self) -> tuple[int, int]:
            nonlocal epoch_calls
            epoch_calls += 1
            return await super().get_epoch_watermarks()

    rec_store = RecordingStore()
    KestRuntime.from_bundle(
        str(env["trust"]),
        str(env["m_jws"]),
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(rec_store),
    )
    assert recorded_clocks == [None]

    def explicit_clock() -> int:
        return 1_700_000_000

    exp = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exp))
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(tracer_provider=tp, meter_provider=mp)

    rec_store2 = RecordingStore()
    rt = KestRuntime.from_bundle(
        str(env["trust"]),
        str(env["m_jws"]),
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(rec_store2),
        clock=explicit_clock,
        telemetry=tel,
    )
    assert recorded_clocks == [None, explicit_clock]

    s = rt.new_session("s-coord-skip")
    async with rt.guard(s, "read_pub", {"q": 1}):
        pass
    # Once session exists, second call skips get_epoch_watermarks()
    calls_after_first = epoch_calls
    async with rt.guard(s, "read_pub", {"q": 2}):
        pass
    assert epoch_calls == calls_after_first
    spans = exp.get_finished_spans()
    assert any(
        sp.attributes is not None and sp.attributes.get("kest.store_backend") == "memory"
        for sp in spans
    )

    # 4. Missing snapshot on commit_tool_response -> EXECUTION_PERMIT_MISSING + late-arrival metric
    class VanishingSnapshotStore(InMemoryCoalescedStore):
        vanish = False

        async def get_snapshot(self, *args: Any, **kwargs: Any) -> Any:
            if self.vanish:
                return None
            return await super().get_snapshot(*args, **kwargs)

    v_store = VanishingSnapshotStore()
    rt_v = KestRuntime.from_bundle(
        str(env["trust"]),
        str(env["m_jws"]),
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(v_store),
        clock=explicit_clock,
        telemetry=tel,
    )
    s_v = rt_v.new_session("s-vanish")
    with pytest.raises(KestDeniedError) as exc_vanish:
        async with rt_v.guard(s_v, "read_pub", {"q": 1}):
            v_store.vanish = True
    assert exc_vanish.value.code == DenialCode.EXECUTION_PERMIT_MISSING
    data = mr.get_metrics_data()
    metric_names = {
        m.name
        for rm in (data.resource_metrics if data else ())
        for sm in rm.scope_metrics
        for m in sm.metrics
    }
    assert "kest_lease_reclaimed_late_arrivals_total" in metric_names
    assert "kest_store_errors_total" not in metric_names


@pytest.mark.asyncio
async def test_langgraph_tool_node_inspects_two_phase_response() -> None:
    from kest_runtime.adapters.langgraph import KestToolNode

    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    m_pub = json.loads(m_pub_json)
    p_pub = json.loads(p_pub_json)
    w_pub = json.loads(w_pub_json)
    l_pub = json.loads(l_pub_json)
    trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "lg-bundle",
            "manifest_signers": [
                {"kid": "m1", "alg": "EdDSA", "jwk": m_pub, "not_after": 2_000_000_000}
            ],
            "policy_signers": [
                {"kid": "p1", "alg": "EdDSA", "jwk": p_pub, "not_after": 2_000_000_000}
            ],
            "approval_signers": [],
            "ledger_verifiers": [
                {
                    "kid": "l1",
                    "alg": "EdDSA",
                    "jwk": l_pub,
                    "not_after": 2_000_000_000,
                    "issuer_id": "lg-svc",
                }
            ],
        }
    )
    manifest_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_epoch": 1,
            "revocation_epoch": 1,
            "exp": 2_000_000_000,
            "coi_groups": {"clients": ["Client_A", "Client_B"]},
            "quarantine_schemas": {},
            "tool_registry": {
                "crm_lookup": {
                    "sensitivity": "sensitive",
                    "adds_taints": [],
                    "egress_class": "none",
                    "mutation_class": "none",
                    "allow_private_egress": False,
                    "zone_mode": {
                        "kind": "two_phase",
                        "request_arg_pointer": "/tenant",
                        "require_precall_scope": False,
                        "pointer": "/tenant",
                        "zone_map": {"a": "Client_A", "b": "Client_B"},
                    },
                }
            },
            "agents": {
                "agent-lg": {
                    "identities": [
                        {"kid": "w1", "alg": "EdDSA", "jwk": w_pub, "not_after": 2_000_000_000}
                    ],
                    "enforcement_mode": "enforce",
                    "allowed_tools": ["crm_lookup"],
                    "allowed_zones": ["Client_A", "Client_B"],
                    "allowed_egress_classes": ["none"],
                    "allowed_mutation_classes": ["none"],
                    "allowed_quarantine_schemas": [],
                    "require_quarantined_return": False,
                    "allow_ephemeral_children": False,
                    "max_depth": 1,
                }
            },
        }
    )
    policy_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_epoch": 1,
            "revocation_epoch": 1,
            "exp": 2_000_000_000,
            "cedar_schema_sha256": SCHEMA_SHA,
            "cedar_policies": "permit(principal, action, resource);",
        }
    )
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, manifest_json
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, policy_json
    )
    rt = KestRuntime.from_bundle(
        trust_json,
        m_jws,
        p_jws,
        agent_id="agent-lg",
        workload_signer=SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        ledger_signer=SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="lg-svc"
        ),
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        clock=lambda: 1_700_000_000,
    )

    def crm_lookup(tenant: str) -> dict[str, str]:
        return {"tenant": tenant} if tenant == "a" else {"missing": "zone"}

    node = KestToolNode(rt, [crm_lookup])
    ok_out = await node.ainvoke(
        {"session_id": "s-lg-ok", "tool_calls": [{"name": "crm_lookup", "args": {"tenant": "a"}}]}
    )
    assert ok_out["tool_results"] == [{"tenant": "a"}]

    bad_out = await node.ainvoke(
        {"session_id": "s-lg-bad", "tool_calls": [{"name": "crm_lookup", "args": {"tenant": "b"}}]}
    )
    assert isinstance(bad_out["tool_results"][0], KestDeniedError)
    assert bad_out["tool_results"][0].code == DenialCode.UNTAGGED_MULTITENANT_RESPONSE
