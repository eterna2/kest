from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, cast

import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    LedgerRecord,
    RotationConfig,
    SegmentArtifact,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime._internal_io import _KEST_INTERNAL_IO, internal_io_scope
from kest_runtime.coordinator import make_segment_signer
from kest_runtime.otel import KestTelemetry
from kest_runtime.stores._archive import format_archive_name, sanitize_archive_component
from kest_runtime.stores._engine import _extract_unverified_jws_payload
from kest_runtime.stores._lock import DirectoryFileLock
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

_CEDAR_SCHEMA = """namespace Kest {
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
_SCHEMA_SHA = hashlib.sha256(_CEDAR_SCHEMA.encode("utf-8")).hexdigest()


def _make_signed_env() -> dict[str, Any]:
    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub_json = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    m_pub = json.loads(m_pub_json)
    p_pub = json.loads(p_pub_json)

    trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "rot-unit-bundle",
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
        "bundle_epoch": 10,
        "revocation_epoch": 10,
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
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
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
        "bundle_epoch": 10,
        "revocation_epoch": 10,
        "exp": 1_800_000_000,
        "cedar_schema_sha256": _SCHEMA_SHA,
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
        "a_priv": a_priv,
        "m_priv": m_priv,
        "p_priv": p_priv,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "manifest": manifest,
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "l_signer": SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="unit-svc"
        ),
    }


class RecordingArchiveSink:
    """In-memory/local-copy ArchiveSink that verifies caller code runs outside internal_io_scope."""

    def __init__(self, archive_root: Path, *, should_succeed: bool = True) -> None:
        self.archive_root = archive_root
        self.should_succeed = should_succeed
        self.raise_exc: Exception | None = None
        self.artifacts: list[SegmentArtifact] = []
        self.internal_io_flags: list[bool] = []
        self.archived_files: list[Path] = []

    async def archive_segment(self, artifact: SegmentArtifact) -> bool:
        self.internal_io_flags.append(_KEST_INTERNAL_IO.get())
        self.artifacts.append(artifact)
        if self.raise_exc is not None:
            raise self.raise_exc
        if not self.should_succeed:
            return False
        dest = self.archive_root / artifact.archive_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(artifact.local_path.read_bytes())
        if dest not in self.archived_files:
            self.archived_files.append(dest)
        return True


def _make_otel_harness() -> tuple[KestTelemetry, InMemorySpanExporter, InMemoryMetricReader]:
    span_exporter = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(span_exporter))
    metric_reader = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[metric_reader])
    tel = KestTelemetry(tracer_provider=tp, meter_provider=mp)
    return tel, span_exporter, metric_reader


def _read_metrics_map(reader: InMemoryMetricReader) -> dict[str, list[Any]]:
    data = reader.get_metrics_data()
    out: dict[str, list[Any]] = {}
    if data is None:
        return out
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                out[m.name] = list(m.data.data_points)
    return out


def _read_all_jws_from_db(db_file: Path) -> list[str]:
    uri = f"{db_file.resolve().as_uri()}?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
        rows = conn.execute(
            "SELECT jws_compact FROM ledger_entries ORDER BY session_id ASC, seq ASC"
        ).fetchall()
    return [str(r[0]) for r in rows]


def _read_segment_meta_row(db_file: Path) -> dict[str, Any] | None:
    uri = f"{db_file.resolve().as_uri()}?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
        cur = conn.execute("SELECT * FROM segment_meta WHERE singleton_id = 1")
        row = cur.fetchone()
        if row is None:
            return None
        cols = [d[0] for d in cur.description]
        return dict(zip(cols, row, strict=True))


# ---------------------------------------------------------------------------
# 1. CUJ 1: Full Rotation, Archival, Unlink, root_hash & Identity Precedence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cuj1_rotation_archive_unlink_root_hash_and_pod_rollout(tmp_path: Path) -> None:
    db_path = tmp_path / "kest.db"
    archive_dir = tmp_path / "archive"
    env = _make_signed_env()
    now = [1_700_000_000]

    tel, span_exp, metric_reader = _make_otel_harness()
    sink = RecordingArchiveSink(archive_dir)
    rot = RotationConfig(
        segment_max_bytes=512 * 1024,
        segment_max_entries=4,
        segment_max_age_seconds=3_600,
        soft_max_disk_bytes=2 * 1024 * 1024,
        max_disk_bytes=4 * 1024 * 1024,
        drain_headroom_bytes=64 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.2,
    )

    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        archive_sink=sink,
        telemetry=tel,
    )
    await store.initialize()
    try:
        # Fresh gen-000001.db has baseline_bytes > 0
        gen1_path = tmp_path / "kest.db.segments" / "gen-000001.db"
        meta1_open = _read_segment_meta_row(gen1_path)
        assert meta1_open is not None
        assert meta1_open["baseline_bytes"] > 0
        assert meta1_open["seal_jws"] is None
        store_id = meta1_open["store_id"]

        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            worker_instance_id="secops-pod-0",
            clock=lambda: now[0],
            telemetry=tel,
        )

        # Session S1: read_pub (seq 0, 1 -> tainted) + crm_a (seq 2, 3 -> reaches 4 entries -> rotates!)
        s1 = rt.new_session()
        async with rt.guard(s1, "read_pub", {"url": "https://example.com"}):
            pass
        pre_entries = await store.read_session_entries(s1.session_id)
        assert len(pre_entries) == 2
        seq0_sha = pre_entries[0].entry_sha256

        now[0] += 5
        async with rt.guard(s1, "crm_a", {"record": "1"}):
            pass

        # Wait for ArchiveWorker cycle to upload and unlink gen-000001.db
        assert store._archive_worker is not None
        for _ in range(40):
            if not gen1_path.exists():
                break
            await asyncio.sleep(0.02)

        assert not gen1_path.exists(), "gen-000001.db should be unlinked after archive_segment=True"
        assert store.health_status()["active_generation"] == 2
        assert store.health_status()["unarchived_segments"] == 0
        assert sink.internal_io_flags and all(f is False for f in sink.internal_io_flags)
        assert len(sink.archived_files) == 1

        # Verify archived gen-000001.db seal_jws via Rust kernel verify_segment_meta
        archived_gen1 = sink.archived_files[0]
        assert f"agent-a/{store_id}/{store_id}-gen-000001-1700000000-" in archived_gen1.as_posix()
        sealed_meta1 = _read_segment_meta_row(archived_gen1)
        assert sealed_meta1 is not None and sealed_meta1["seal_jws"] is not None
        verified_claims1 = json.loads(
            kest_kernel.verify_segment_meta(str(env["trust"]), sealed_meta1["seal_jws"])
        )
        assert verified_claims1["agent_id"] == "agent-a"
        assert verified_claims1["worker_instance_id"] == "secops-pod-0"
        assert verified_claims1["store_id"] == store_id
        assert verified_claims1["entry_count"] == 4

        # Continue S1 in gen-000002.db AFTER gen-000001.db (seq=0) has been unlinked locally!
        now[0] += 5
        span_exp.clear()
        async with rt.guard(s1, "crm_a", {"record": "2"}):
            pass

        spans = span_exp.get_finished_spans()
        assert spans
        for sp in spans:
            assert sp.attributes is not None
            assert sp.attributes["kest.root_hash"] == seq0_sha

        gen2_entries = await store.read_session_entries(s1.session_id)
        assert [e.seq for e in gen2_entries] == [4, 5]
        assert all(e.trace_id is not None and len(e.trace_id) == 32 for e in gen2_entries)

        # Verify partial-prefix chain on gen-000002.db alone AND full chain across archived + active
        gen2_path = tmp_path / "kest.db.segments" / "gen-000002.db"
        gen2_jws = _read_all_jws_from_db(gen2_path)
        partial_res = json.loads(
            kest_kernel.verify_ledger_chain(
                str(env["trust"]), gen2_jws, [], allow_archived_prefix=True
            )
        )
        assert partial_res["merkle_verified"] is True

        full_jws = _read_all_jws_from_db(archived_gen1) + gen2_jws
        assert len(full_jws) == 6
        full_res = json.loads(kest_kernel.verify_ledger_chain(str(env["trust"]), full_jws, []))
        assert full_res["merkle_verified"] is True
        assert full_res["failures"] == []

        metrics_map = _read_metrics_map(metric_reader)
        assert any(dp.value >= 1 for dp in metrics_map.get("kest_ledger_rotations_total", []))
        assert any(
            dp.attributes.get("outcome") == "ok"
            for dp in metrics_map.get("kest_ledger_archive_attempts_total", [])
        )
    finally:
        await store.close()

    # Simulate pod rollout: reopen with new ephemeral worker_instance_id="secops-pod-1"
    now[0] += 20
    store2 = SqliteCoalescedStore(db_path, rotation=rot, archive_sink=sink)
    await store2.initialize()
    try:
        # Hydrated agent_id, opened_at_utc, baseline_bytes > 0, and store_id from CURRENT/segment_meta
        assert store2.agent_id == "agent-a"
        assert store2._generation_baseline_bytes > 0
        assert store2._segment_opened_at_utc == 1_700_000_005

        _rt2 = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store2),
            worker_instance_id="secops-pod-1",
            clock=lambda: now[0],
        )
        new_gen = await store2.rotate_now()
        assert new_gen == 3
        for _ in range(40):
            if len(sink.archived_files) >= 2:
                break
            await asyncio.sleep(0.02)
        assert len(sink.archived_files) == 2
        sealed_meta2 = _read_segment_meta_row(sink.archived_files[1])
        assert sealed_meta2 is not None
        verified_claims2 = json.loads(
            kest_kernel.verify_segment_meta(str(env["trust"]), sealed_meta2["seal_jws"])
        )
        assert verified_claims2["worker_instance_id"] == "secops-pod-1"
        assert verified_claims2["store_id"] == store_id
        assert verified_claims2["prev_generation"] == 1
        assert (
            verified_claims2["prev_segment_sha256"]
            == hashlib.sha256(archived_gen1.read_bytes()).hexdigest()
        )
    finally:
        await store2.close()


@pytest.mark.asyncio
async def test_identity_precedence_deferral_and_conflict_guards(tmp_path: Path) -> None:
    env = _make_signed_env()
    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        segment_max_entries=1,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        disk_check_interval_commits=1,
    )

    # 1. Deferral & rotate_now rejection when segment_signer or agent_id is unset
    db1 = tmp_path / "defer.db"
    s_defer = SqliteCoalescedStore(db1, rotation=rot)
    await s_defer.initialize()
    try:
        with pytest.raises(KestDeniedError) as exc_no_sig:
            await s_defer.rotate_now()
        assert exc_no_sig.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert s_defer.health_status()["rotation_deferred_reason"] == "segment_signer_unset"

        s_defer.set_segment_signer(make_segment_signer(env["l_signer"]))
        with pytest.raises(KestDeniedError) as exc_no_agent:
            await s_defer.rotate_now()
        assert exc_no_agent.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert s_defer.health_status()["rotation_deferred_reason"] == "agent_id_unset"

        s_defer.configure_identity("agent-a")
        assert s_defer.health_status()["rotation_deferred_reason"] is None
        with pytest.raises(ValueError, match="cannot rebind"):
            s_defer.configure_identity("agent-b")

        assert await s_defer.rotate_now(now_utc=1_700_000_100) == 2
    finally:
        await s_defer.close()

    # Reopening against persisted agent_id="agent-a" with conflicting constructor agent_id raises ValueError
    s_conflict = SqliteCoalescedStore(db1, rotation=rot, agent_id="other-agent")
    with pytest.raises(ValueError, match="conflicts with persisted"):
        await s_conflict.initialize()
    await s_conflict.close()

    # 2. Explicit worker_instance_id and clock on store take precedence over KestRuntime
    db2 = tmp_path / "prec.db"

    def _pinned_clock() -> int:
        return 1_755_555_555

    s_prec = SqliteCoalescedStore(
        db2,
        rotation=rot,
        worker_instance_id="explicit-store-worker",
        clock=_pinned_clock,
    )
    await s_prec.initialize()
    try:
        _rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(s_prec),
            worker_instance_id="runtime-override-worker",
            clock=lambda: 1_700_000_000,
        )
        assert s_prec.worker_instance_id == "explicit-store-worker"
        assert s_prec.clock() == 1_755_555_555
    finally:
        await s_prec.close()


# ---------------------------------------------------------------------------
# 2. CUJ 2: Two-Stage Disk Pressure, Drain Headroom, ENOSPC & Step 5 Timeout
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cuj2_two_stage_disk_pressure_inflight_drain_and_lease_recovery(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "pressure.db"
    archive_dir = tmp_path / "archive"
    env = _make_signed_env()

    # Add a two_phase tool so we can hold an active ExecutionPermit across hard_blocked pressure
    m = dict(env["manifest"])
    m["tool_registry"]["crm_2p"] = {
        "sensitivity": "sensitive",
        "adds_taints": ["sensitive_data"],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {
            "kind": "two_phase",
            "request_arg_pointer": "/account_id",
            "require_precall_scope": False,
            "pointer": "/account_id",
            "zone_map": {"a1": "Client_A", "b1": "Client_B"},
        },
    }
    m["agents"]["agent-a"]["allowed_tools"].append("crm_2p")
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m)
    )

    now = [1_700_000_000]
    sink = RecordingArchiveSink(archive_dir, should_succeed=False)

    # First probe baseline DB size so soft/max thresholds are deterministic across SQLite builds
    rot = RotationConfig(
        segment_max_bytes=128 * 1024,
        segment_max_entries=2,
        soft_max_disk_bytes=260 * 1024,
        max_disk_bytes=360 * 1024,
        drain_headroom_bytes=256 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.1,
    )
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        archive_sink=sink,
        lease_ttl_seconds=5,
    )
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            m_jws,
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
        )

        # Create a crashed two-phase call whose lease will expire while disk is hard_blocked
        s_crashed = rt.new_session()
        with pytest.raises(RuntimeError):
            async with rt.guard(s_crashed, "crm_2p", {"q": "x"}):
                raise RuntimeError("simulated tool crash")

        # Hold a live in-flight two-phase permit C_inflight before reaching max_disk_bytes
        s_inflight = rt.new_session()
        guard_cm = rt.guard(s_inflight, "crm_2p", {"q": "live"})
        permit_inflight = await guard_cm.__aenter__()
        inflight_exited = False
        try:
            saw_soft_warn = False
            for i in range(20):
                st = store.health_status()["pressure_state"]
                if st == "soft_warn":
                    saw_soft_warn = True
                if st == "hard_blocked":
                    break
                try:
                    async with rt.guard(rt.new_session(), "read_pub", {"i": i}):
                        if store.health_status()["pressure_state"] == "soft_warn":
                            saw_soft_warn = True
                except KestDeniedError as denied:
                    assert denied.code == DenialCode.LEDGER_WRITE_FAILED
                    break

            assert saw_soft_warn, "expected to observe soft_warn before hard_blocked"
            assert store.health_status()["pressure_state"] == "hard_blocked"
            assert store.health_status()["unarchived_segments"] >= 1

            # Advance past lease_ttl_seconds so s_crashed's inflight lease is expired
            now[0] += 10

            # New call on s_crashed MUST fail closed with LEDGER_WRITE_FAILED, AFTER committing
            # pre-rejection INDETERMINATE lease recovery in its own dedicated transaction!
            with pytest.raises(KestDeniedError) as exc_blocked:
                async with rt.guard(s_crashed, "read_pub", {}):
                    pass
            assert exc_blocked.value.code == DenialCode.LEDGER_WRITE_FAILED

            crashed_entries = await store.read_session_entries(s_crashed.session_id)
            assert [e.event_kind for e in crashed_entries] == ["INTENT", "INDETERMINATE"]
            assert crashed_entries[1].trace_id is None

            # Direct append_entry also fails closed populating entry_id & trace_id
            with pytest.raises(KestDeniedError) as exc_app:
                await store.append_entry(
                    LedgerRecord(
                        entry_id="ent-direct-1",
                        session_id="s-direct",
                        seq=0,
                        parent_hashes=[],
                        event_kind="DENY",
                        denial_code="LEDGER_WRITE_FAILED",
                        entry_sha256="a" * 64,
                        jws_compact="a.b.c",
                        created_at_utc=now[0],
                        trace_id="1" * 32,
                    )
                )
            assert exc_app.value.code == DenialCode.LEDGER_WRITE_FAILED
            assert exc_app.value.entry_id == "ent-direct-1"
            assert exc_app.value.trace_id == "1" * 32

            # Unconditionally allowed single-row updates succeed during hard_blocked
            await store.update_epoch_watermarks(11, 10, now[0])
            assert await store.get_epoch_watermarks() == (11, 10)
            assert await store._persist_tailer_cursor("siem-1", 1, 2, now[0]) is True

            # In-flight C_inflight completes commit_post_response cleanly within drain_headroom_bytes!
            gate = await permit_inflight.inspect_response(json.dumps({"account_id": "a1"}).encode())
            assert gate.decision == "Allow"
            await guard_cm.__aexit__(None, None, None)
            inflight_exited = True
        finally:
            if not inflight_exited:
                with contextlib.suppress(Exception):
                    await guard_cm.__aexit__(RuntimeError, RuntimeError("abort"), None)

        # Recover ArchiveSink: sealed segments upload & unlink, pressure returns to "ok"
        sink.should_succeed = True
        assert store._archive_worker is not None
        store._archive_worker.wake()
        for _ in range(50):
            if store.health_status()["pressure_state"] == "ok":
                break
            await asyncio.sleep(0.03)

        assert store.health_status()["pressure_state"] == "ok"
        assert store.health_status()["unarchived_segments"] == 0

        # New calls resume cleanly!
        async with rt.guard(rt.new_session(), "read_pub", {"resumed": True}):
            pass
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_free_space_headroom_prestage_enospc_and_step5_seal_pending(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _make_signed_env()
    rot = RotationConfig(
        segment_max_bytes=512 * 1024,
        segment_max_entries=2,
        soft_max_disk_bytes=1024 * 1024,
        max_disk_bytes=2 * 1024 * 1024,
        drain_headroom_bytes=64 * 1024,
        disk_check_interval_commits=1,
    )
    db_path = tmp_path / "edge.db"
    store = SqliteCoalescedStore(db_path, rotation=rot)
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_000,
        )

        # 1. Pre-staging ENOSPC leaves gen-000001.db UNSEALED and preserves caller commit!
        orig_copy = store._copy_live_tables_to_tmp_sync

        def _fail_prestage(*_args: Any, **_kwargs: Any) -> None:
            raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(store, "_copy_live_tables_to_tmp_sync", _fail_prestage)
        async with rt.guard(rt.new_session(), "read_pub", {}):
            pass
        assert store.health_status()["active_generation"] == 1
        assert "disk is full" in (store.health_status()["last_rotation_error"] or "")
        gen1_meta = _read_segment_meta_row(store._active_db_path)
        assert gen1_meta is not None and gen1_meta["seal_jws"] is None
        monkeypatch.setattr(store, "_copy_live_tables_to_tmp_sync", orig_copy)

        # 2. Step 5 reader-drain timeout transitions to "seal_pending" + _pending_cutover,
        #    and releasing reader completes cutover on next operation without setting WAL on gen-1!
        store._reader_drain_timeout_seconds = 0.05
        assert store._acquire_generation_reader(1) is True
        try:
            # Single commit triggers post-commit rotation on gen-1 while reader refcount is held
            await store.append_entry(
                LedgerRecord(
                    entry_id="ent-trigger-seal-pending",
                    session_id="s-seal-pending",
                    seq=0,
                    parent_hashes=[],
                    event_kind="DENY",
                    denial_code="CEDAR_DEFAULT_DENY",
                    entry_sha256="c" * 64,
                    jws_compact="a.b.c",
                    created_at_utc=1_700_000_000,
                )
            )
            assert store._pending_cutover is True
            with store._reader_cond:
                assert store._gen_readers[1].state == "seal_pending"
        finally:
            store._release_generation_reader(1)

        # Next operation completes pending cutover to gen-000002.db cleanly
        store._reader_drain_timeout_seconds = 2.0
        await store.get_epoch_watermarks()
        assert store._pending_cutover is False
        assert store.health_status()["active_generation"] == 2
        gen1_file = tmp_path / "edge.db.segments" / "gen-000001.db"
        assert not Path(f"{gen1_file}-wal").exists()
        assert not Path(f"{gen1_file}-shm").exists()

        # Verify gen-000002.db prev_segment_sha256 matches sealed gen-000001.db bytes
        gen2_meta = _read_segment_meta_row(tmp_path / "edge.db.segments" / "gen-000002.db")
        assert gen2_meta is not None
        assert (
            gen2_meta["prev_segment_sha256"] == hashlib.sha256(gen1_file.read_bytes()).hexdigest()
        )

        # 3. Physical free space < drain_headroom_bytes escalates immediately to hard_blocked
        monkeypatch.setattr(store, "_disk_free_bytes", lambda _p: 1024)
        with pytest.raises(KestDeniedError) as exc_free:
            async with rt.guard(rt.new_session(), "read_pub", {}):
                pass
        assert exc_free.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert store.health_status()["pressure_state"] == "hard_blocked"
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# 3. Non-Mutating v2.0 Single-File Upgrade & Fail-Closed root_hash Backfill
# ---------------------------------------------------------------------------


def _create_legacy_v20_db(db_path: Path, env: dict[str, Any], *, pad_bytes: int = 0) -> str:
    """Build a genuine v2.0-schema single-file DB (user_version=0, 17-col session_state)."""
    legacy_ddl = [
        """
        CREATE TABLE session_state (
            session_id               TEXT PRIMARY KEY,
            schema_version           TEXT NOT NULL,
            state_version            INTEGER NOT NULL,
            next_seq                 INTEGER NOT NULL,
            tip_hash                 TEXT NOT NULL,
            pinned_manifest_digest   TEXT NOT NULL,
            pinned_policy_digest     TEXT NOT NULL,
            pinned_bundle_epoch      INTEGER NOT NULL,
            scope_taints_json        TEXT NOT NULL,
            scope_parents_json       TEXT NOT NULL,
            scope_limits_json        TEXT NOT NULL,
            coi_locks_json           TEXT NOT NULL,
            observed_zones_json      TEXT NOT NULL,
            is_locked                INTEGER NOT NULL DEFAULT 0,
            quarantined_returns      INTEGER NOT NULL DEFAULT 0,
            quarantined_return_bytes INTEGER NOT NULL DEFAULT 0,
            expires_at_utc           INTEGER NOT NULL
        )
        """,
        """
        CREATE TABLE consumed_jtis (
            kind           TEXT NOT NULL CHECK (kind IN ('pop', 'approval')),
            jti            TEXT NOT NULL,
            session_id     TEXT NOT NULL,
            expires_at_utc INTEGER NOT NULL,
            PRIMARY KEY (kind, jti)
        )
        """,
        """
        CREATE TABLE epoch_watermarks (
            singleton_id         INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            max_bundle_epoch     INTEGER NOT NULL,
            max_revocation_epoch INTEGER NOT NULL,
            updated_at_utc       INTEGER NOT NULL
        )
        """,
        "INSERT INTO epoch_watermarks VALUES (1, 10, 10, 1700000000)",
        """
        CREATE TABLE inflight_intents (
            entry_id             TEXT PRIMARY KEY,
            session_id           TEXT NOT NULL,
            scope_id             TEXT NOT NULL,
            worker_instance_id   TEXT NOT NULL,
            lease_expires_at_utc INTEGER NOT NULL,
            tool_id              TEXT NOT NULL,
            payload_sha256       TEXT NOT NULL,
            worst_taints_json    TEXT NOT NULL,
            worst_zones_json     TEXT NOT NULL,
            created_at_utc       INTEGER NOT NULL
        )
        """,
        """
        CREATE TABLE ledger_entries (
            entry_id           TEXT PRIMARY KEY,
            session_id         TEXT NOT NULL,
            seq                INTEGER NOT NULL,
            parent_hashes_json TEXT NOT NULL,
            event_kind         TEXT NOT NULL,
            denial_code        TEXT,
            entry_sha256       TEXT NOT NULL,
            jws_compact        TEXT NOT NULL,
            created_at_utc     INTEGER NOT NULL,
            UNIQUE(session_id, seq)
        )
        """,
    ]

    bundle = kest_kernel.CompiledBundle.from_bundles(
        str(env["trust"]), str(env["m_jws"]), str(env["p_jws"]), 1_700_000_000
    )
    limits = json.loads(bundle.charter_effective_limits_json("agent-a"))
    scope_limits = {
        "root": {
            "agent_id": "agent-a",
            "effective_limits": limits,
            "remaining_depth": limits["remaining_depth"],
        }
    }
    l_signer = env["l_signer"]
    entry0_payload = {
        "schema_version": "2.0",
        "kid": l_signer.kid,
        "issuer_id": l_signer.issuer_id,
        "entry_id": "ent-legacy-0",
        "parent_hashes": [],
        "session_id": "legacy-sess",
        "scope_id": "root",
        "seq": 0,
        "event_kind": "INTENT",
        "action_kind": "ToolCall",
        "denial_code": None,
        "tool_id": "read_pub",
        "zone_id": None,
        "bundle_epoch": bundle.bundle_epoch,
        "manifest_digest": bundle.manifest_digest,
        "enforcement_mode": "enforce",
        "matched_cedar_rule_ids": ["allow-all-safe"],
        "payload_sha256": "0" * 64,
        "approval_jti": None,
        "approver_kid": None,
        "witnessed_peer": None,
        "created_at_utc": 1_700_000_000,
    }
    jws0 = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        l_signer.kid,
        l_signer.alg,
        l_signer.private_pkcs8_pem,
        json.dumps(entry0_payload),
    )
    sha0 = hashlib.sha256(jws0.encode("utf-8")).hexdigest()

    with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
        for stmt in legacy_ddl:
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO ledger_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("ent-legacy-0", "legacy-sess", 0, "[]", "INTENT", None, sha0, jws0, 1_700_000_000),
        )
        conn.execute(
            "INSERT INTO session_state VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-sess",
                "2.0",
                1,
                1,
                sha0,
                bundle.manifest_digest,
                bundle.policy_digest,
                bundle.bundle_epoch,
                json.dumps({"root": {"untrusted_input": 1}}),
                json.dumps({"root": None}),
                json.dumps(scope_limits),
                "{}",
                "[]",
                0,
                0,
                0,
                1_700_086_400,
            ),
        )
        if pad_bytes > 0:
            # Pad with dummy completed rows so legacy file exceeds max_disk_bytes
            blob_pad = "x" * 8_000
            count = (pad_bytes // 8_000) + 2
            for idx in range(count):
                conn.execute(
                    "INSERT INTO ledger_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        f"pad-{idx}",
                        f"pad-sess-{idx}",
                        0,
                        "[]",
                        "DENY",
                        "CEDAR_DEFAULT_DENY",
                        "b" * 64,
                        blob_pad,
                        1_700_000_000,
                    ),
                )
        conn.commit()
    return sha0


@pytest.mark.asyncio
async def test_non_mutating_v20_upgrade_over_max_disk_bytes_and_fail_closed_backfill(
    tmp_path: Path,
) -> None:
    env = _make_signed_env()
    db_path = tmp_path / "v20.db"
    archive_dir = tmp_path / "archive"
    # Pad v20.db to ~160 KB, larger than max_disk_bytes=120 KB!
    seq0_sha = _create_legacy_v20_db(db_path, env, pad_bytes=150_000)
    orig_bytes = db_path.read_bytes()
    assert len(orig_bytes) > 120 * 1024

    sink = RecordingArchiveSink(archive_dir)
    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=80 * 1024,
        max_disk_bytes=120 * 1024,
        drain_headroom_bytes=32 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.1,
    )
    store = SqliteCoalescedStore(db_path, rotation=rot, archive_sink=sink)
    await store.initialize()
    try:
        # Original v2.0 db_path MUST remain byte-for-byte untouched!
        assert db_path.read_bytes() == orig_bytes
        assert store._generation_baseline_bytes == 0
        hs_before = store.health_status()
        assert hs_before["superseded_db_bytes"] == len(orig_bytes)

        # Wire runtime AFTER initialize() (standard startup order); pre-admission / post-wiring
        # rotation rotates migrated gen-000001.db -> gen-000002.db and archives gen-000001.db
        # without deadlocking even though gen-000001.db >= max_disk_bytes!
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_100,
        )
        s_legacy = rt.new_session("legacy-sess")
        async with rt.guard(s_legacy, "crm_a", {"q": "upgraded"}):
            pass

        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)

        assert store.health_status()["active_generation"] >= 2
        assert store.health_status()["unarchived_segments"] == 0
        assert db_path.read_bytes() == orig_bytes

        # Verify backfilled root_hash persisted across rotation into gen-000002.db
        gen2_entries = await store.read_session_entries("legacy-sess")
        assert [e.seq for e in gen2_entries] == [1, 2]
        st_legacy = await store._on_worker(
            lambda: store._make_tx_backend(store._ensure_conn_sync()).get_session("legacy-sess")
        )
        assert st_legacy is not None
        assert st_legacy.root_hash == seq0_sha
    finally:
        await store.close()

    # Corrupt v2.0 DB missing seq=0 for session with next_seq > 0 MUST fail closed
    bad_db = tmp_path / "bad_v20.db"
    _create_legacy_v20_db(bad_db, env)
    with contextlib.closing(sqlite3.connect(str(bad_db))) as conn:
        conn.execute("DELETE FROM ledger_entries WHERE session_id = 'legacy-sess' AND seq = 0")
        conn.commit()

    bad_store = SqliteCoalescedStore(bad_db)
    with pytest.raises(KestDeniedError) as exc_bad:
        await bad_store.initialize()
    assert exc_bad.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    await bad_store.close()


# ---------------------------------------------------------------------------
# 4. .kest.lock Exclusion, Triggers, Crash Recovery & Unlinking Timeout
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_directory_file_lock_multiprocess_exclusion_and_no_unlink(tmp_path: Path) -> None:
    db_path = tmp_path / "locked.db"
    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
    )
    store1 = SqliteCoalescedStore(db_path, rotation=rot)
    await store1.initialize()
    lock_file = tmp_path / "locked.db.segments" / ".kest.lock"
    assert lock_file.exists()

    try:
        # Intra-process second store fails closed
        store2 = SqliteCoalescedStore(db_path, rotation=rot)
        with pytest.raises(KestDeniedError) as exc_intra:
            await store2.initialize()
        assert exc_intra.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
        await store2.close()

        # Cross-process child attempting to lock the same .kest.lock fails closed
        probe_code = (
            "import sys\n"
            "from kest_runtime.errors import KestDeniedError\n"
            "from kest_runtime.stores._lock import DirectoryFileLock\n"
            f"lk = DirectoryFileLock({str(lock_file)!r})\n"
            "try:\n"
            "    lk.acquire()\n"
            "except KestDeniedError as e:\n"
            "    print(e.code.value)\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        with internal_io_scope():
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                probe_code,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await proc.communicate()
        assert proc.returncode == 0, f"expected lock rejection, stderr={stderr_b.decode()}"
        assert "SESSION_STORE_UNAVAILABLE" in stdout_b.decode()
    finally:
        await store1.close()

    # .kest.lock MUST NOT be unlinked on close, and subsequent store can acquire it cleanly
    assert lock_file.exists()
    with DirectoryFileLock(lock_file) as lk_after:
        assert lk_after.is_locked is True


@pytest.mark.asyncio
async def test_segment_meta_recursive_triggers_post_seal_immutability_and_crash_recovery(
    tmp_path: Path,
) -> None:
    env = _make_signed_env()
    db_path = tmp_path / "trig.db"
    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
    )
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        agent_id="agent-a",
        segment_signer=make_segment_signer(env["l_signer"]),
        clock=lambda: 1_700_000_000,
    )
    await store.initialize()
    try:

        def _check_unsealed_triggers() -> None:
            conn = store._ensure_conn_sync()
            rec_trig = int(conn.execute("PRAGMA recursive_triggers;").fetchone()[0])
            assert rec_trig == 1
            with pytest.raises(sqlite3.DatabaseError, match="at most one row"):
                conn.execute(
                    "INSERT OR REPLACE INTO segment_meta ("
                    "singleton_id, generation, segment_id, store_id, agent_id, "
                    "worker_instance_id, entry_count, opened_at_utc, baseline_bytes"
                    ") VALUES (1, 99, 's', 'st', 'a', 'w', 0, 1, 0)"
                )
            with pytest.raises(sqlite3.DatabaseError, match="immutable"):
                conn.execute("DELETE FROM segment_meta")

        await store._on_worker(_check_unsealed_triggers)
        await store.rotate_now(now_utc=1_700_000_050)
    finally:
        await store.close()

    # Inspect sealed gen-000001.db triggers directly
    gen1_path = tmp_path / "trig.db.segments" / "gen-000001.db"
    with contextlib.closing(sqlite3.connect(str(gen1_path))) as sconn:
        sconn.execute("PRAGMA recursive_triggers = ON;")
        with pytest.raises(sqlite3.DatabaseError, match="segment_meta is sealed"):
            sconn.execute("UPDATE segment_meta SET agent_id = 'tampered'")
        with pytest.raises(sqlite3.DatabaseError, match="segment is sealed"):
            sconn.execute(
                "INSERT INTO ledger_entries ("
                "entry_id, session_id, seq, parent_hashes_json, event_kind, "
                "denial_code, entry_sha256, jws_compact, created_at_utc"
                ") VALUES ('e1', 's1', 0, '[]', 'DENY', NULL, 'aa', 'a.b.c', 1)"
            )

    # Simulate crash between Step 4 (gen-000002.db sealed in WAL mode) and Step 7 (CURRENT flip):
    # Seal gen-000002.db manually + leave orphaned gen-000003.db.tmp while CURRENT still says 2!
    seg_dir = tmp_path / "trig.db.segments"
    gen2_path = seg_dir / "gen-000002.db"
    meta2 = _read_segment_meta_row(gen2_path)
    assert meta2 is not None
    signer = make_segment_signer(env["l_signer"])
    seal2 = signer(
        {
            "store_id": meta2["store_id"],
            "agent_id": meta2["agent_id"],
            "worker_instance_id": meta2["worker_instance_id"],
            "generation": 2,
            "segment_id": meta2["segment_id"],
            "prev_generation": meta2["prev_generation"],
            "prev_segment_id": meta2["prev_segment_id"],
            "prev_segment_sha256": meta2["prev_segment_sha256"],
            "entry_count": 0,
            "min_created_at_utc": None,
            "max_created_at_utc": None,
            "merkle_entries_digest": hashlib.sha256(b"").hexdigest(),
            "sealed_at_utc": 1_700_000_100,
        }
    )
    with contextlib.closing(sqlite3.connect(str(gen2_path))) as c2:
        c2.execute("PRAGMA journal_mode = WAL;")
        c2.execute(
            "UPDATE segment_meta SET merkle_entries_digest = ?, sealed_at_utc = ?, seal_jws = ? "
            "WHERE singleton_id = 1",
            (hashlib.sha256(b"").hexdigest(), 1_700_000_100, seal2),
        )
        c2.commit()
    orphan_tmp = seg_dir / "gen-000003.db.tmp"
    orphan_tmp.write_bytes(b"corrupt-partial-tmp")

    # Cold boot recovers sealed active generation -> switches gen-2 to DELETE, creates gen-3, flips CURRENT
    recovered = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        agent_id="agent-a",
        segment_signer=signer,
        clock=lambda: 1_700_000_200,
    )
    await recovered.initialize()
    try:
        assert not orphan_tmp.exists()
        assert recovered.health_status()["active_generation"] == 3
        assert not Path(f"{gen2_path}-wal").exists()
        gen3_meta = _read_segment_meta_row(seg_dir / "gen-000003.db")
        assert gen3_meta is not None
        assert gen3_meta["prev_generation"] == 2
        assert (
            gen3_meta["prev_segment_sha256"] == hashlib.sha256(gen2_path.read_bytes()).hexdigest()
        )
    finally:
        await recovered.close()


@pytest.mark.asyncio
async def test_unlinking_timeout_reverts_to_sealed_ro_and_read_skips_unlinking(
    tmp_path: Path,
) -> None:
    env = _make_signed_env()
    db_path = tmp_path / "unlink_race.db"
    archive_dir = tmp_path / "archive"
    sink = RecordingArchiveSink(archive_dir, should_succeed=False)
    rot = RotationConfig(
        segment_max_bytes=512 * 1024,
        segment_max_entries=2,
        soft_max_disk_bytes=1024 * 1024,
        max_disk_bytes=2 * 1024 * 1024,
        drain_headroom_bytes=32 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.1,
    )
    store = SqliteCoalescedStore(db_path, rotation=rot, archive_sink=sink)
    store._unlink_drain_timeout_seconds = 0.05
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_000,
        )
        s = rt.new_session()
        async with rt.guard(s, "read_pub", {}):
            pass
        assert store.health_status()["active_generation"] == 2
        async with rt.guard(s, "crm_a", {}):
            pass

        # Both gen-1 and gen-2 are on disk; multi-segment read_session_entries returns all 4
        all_entries = await store.read_session_entries(s.session_id)
        assert [e.seq for e in all_entries] == [0, 1, 2, 3]
        assert [e.seq for e in await store.read_session_entries(s.session_id, limit=3)] == [0, 1, 2]

        # Hold a "sealed_ro" reader refcount on gen-1 so unlink times out and reverts to "sealed_ro"!
        assert store._acquire_generation_reader(1, allowed_states=("sealed_ro",)) is True
        try:
            unlinked, err = await asyncio.to_thread(store.unlink_archived_segment_sync, 1)
            assert unlinked is False
            assert err is not None and "timed out" in err
            with store._reader_cond:
                assert store._gen_readers[1].state == "sealed_ro"
            assert (tmp_path / "unlink_race.db.segments" / "gen-000001.db").exists()
        finally:
            store._release_generation_reader(1)

        # Simulate gen-1 in "unlinking" state during read_session_entries -> skipped cleanly
        with store._reader_cond:
            store._gen_readers[1].state = "unlinking"
        try:
            partial = await store.read_session_entries(s.session_id)
            assert [e.seq for e in partial] == [2, 3]
        finally:
            with store._reader_cond:
                store._gen_readers[1].state = "sealed_ro"

        # Test ArchiveSink raising an exception -> isolated into last_archive_error and retried
        sink.raise_exc = RuntimeError("transient remote archive 503")
        assert store._archive_worker is not None
        await store._archive_worker.wait_one_cycle(timeout_seconds=2.0)
        assert "transient remote archive 503" in (store.health_status()["last_archive_error"] or "")

        # Enable sink: ArchiveWorker retries and unlinks gen-1 & gen-2 cleanly
        sink.raise_exc = None
        sink.should_succeed = True
        assert store._archive_worker is not None
        await store._archive_worker.wait_one_cycle(timeout_seconds=2.0)
        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)
        assert store.health_status()["unarchived_segments"] == 0
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# 5. backup_live_state(), acknowledge_archived(), Restore Clamp & Sanitization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_backup_live_state_pinning_mid_backup_retry_restore_and_acknowledge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _make_signed_env()
    now = [1_700_000_000]

    # 1. Pre-init fail-closed & pages_per_step validation
    uninit = SqliteCoalescedStore(tmp_path / "uninit.db")
    with pytest.raises(ValueError, match="pages_per_step"):
        await uninit.backup_live_state(tmp_path / "b.db", pages_per_step=0)
    with pytest.raises(ValueError, match="pages_per_step"):
        await uninit.backup_live_state(tmp_path / "b.db", pages_per_step=False)
    with pytest.raises(KestDeniedError) as exc_pre:
        await uninit.backup_live_state(tmp_path / "b.db")
    assert exc_pre.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    await uninit.close()

    # 2. Single-file (rotation=None) backup_live_state
    sf_db = tmp_path / "single.db"
    sf_store = SqliteCoalescedStore(sf_db, session_ttl_seconds=50, clock=lambda: now[0])
    await sf_store.initialize()
    try:
        assert sf_store.health_status()["soft_max_disk_bytes"] is None
        assert len(sf_store.health_status()) == 14
        sf_rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(sf_store),
            clock=lambda: now[0],
        )
        async with sf_rt.guard(sf_rt.new_session(), "read_pub", {}):
            pass
        now[0] += 30
        async with sf_rt.guard(sf_rt.new_session(), "read_pub", {}):
            pass
        now[0] += 30  # first session is now expired (expires_at < now), second still active!

        sf_bak = tmp_path / "backups" / "single_bak.db"
        sf_summary = await sf_store.backup_live_state(sf_bak)
        assert sf_summary["generation"] == 1
        assert sf_summary["store_id"] is None
        assert sf_summary["active_sessions"] == 1
        assert sf_summary["max_bundle_epoch"] == 10
        assert sf_summary["sha256"] == hashlib.sha256(sf_bak.read_bytes()).hexdigest()
        assert not Path(f"{sf_bak}.current.json").exists()
    finally:
        await sf_store.close()

    # 3. Rotation mode backup_live_state, mid-backup seal retry, cold restore cursor clamp & acknowledge_archived
    rot_db = tmp_path / "rot.db"
    rot = RotationConfig(
        segment_max_bytes=512 * 1024,
        soft_max_disk_bytes=1024 * 1024,
        max_disk_bytes=2 * 1024 * 1024,
        drain_headroom_bytes=32 * 1024,
    )
    r_store = SqliteCoalescedStore(rot_db, rotation=rot, clock=lambda: now[0])
    await r_store.initialize()
    try:
        r_rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(r_store),
            clock=lambda: now[0],
        )
        async with r_rt.guard(r_rt.new_session(), "read_pub", {}):
            pass
        # Seed a tailer_cursor pointing ahead (gen 9) to test cold-restore clamping later
        await r_store._persist_tailer_cursor("siem-a", 9, 42, now[0])

        # Simulate mid-backup seal on first backup pass: seal gen-1 on first pin acquisition
        calls = [0]
        orig_pin = r_store._acquire_active_backup_pin

        def _pin_with_simulated_seal(timeout_seconds: float = 5.0) -> Any:
            calls[0] += 1
            if calls[0] == 1:
                r_store._pending_cutover = True
                # Seal gen-1 in-place on worker connection to simulate mid-backup seal
                signer = r_store._segment_signer
                assert signer is not None
                meta = _read_segment_meta_row(r_store._active_db_path)
                assert meta is not None
                sha_rows = _read_all_jws_from_db(r_store._active_db_path)
                shas = [hashlib.sha256(j.encode()).hexdigest() for j in sha_rows]
                digest = hashlib.sha256("\n".join(shas).encode("ascii")).hexdigest()
                jws_seal = signer(
                    {
                        "store_id": meta["store_id"],
                        "agent_id": meta["agent_id"],
                        "worker_instance_id": meta["worker_instance_id"],
                        "generation": 1,
                        "segment_id": meta["segment_id"],
                        "prev_generation": None,
                        "prev_segment_id": None,
                        "prev_segment_sha256": None,
                        "entry_count": len(shas),
                        "min_created_at_utc": now[0],
                        "max_created_at_utc": now[0],
                        "merkle_entries_digest": digest,
                        "sealed_at_utc": now[0],
                    }
                )
                with contextlib.closing(sqlite3.connect(str(r_store._active_db_path))) as sc:
                    sc.execute(
                        "UPDATE segment_meta SET entry_count = ?, min_created_at_utc = ?, "
                        "max_created_at_utc = ?, merkle_entries_digest = ?, sealed_at_utc = ?, "
                        "seal_jws = ? WHERE singleton_id = 1",
                        (len(shas), now[0], now[0], digest, now[0], jws_seal),
                    )
                    sc.commit()
                return ("need_cutover", 1, r_store._active_db_path, r_store._store_id)
            return orig_pin(timeout_seconds)

        monkeypatch.setattr(r_store, "_acquire_active_backup_pin", _pin_with_simulated_seal)
        rot_bak = tmp_path / "backups" / "rot_bak.db"
        bak_summary = await r_store.backup_live_state(rot_bak)
        monkeypatch.setattr(r_store, "_acquire_active_backup_pin", orig_pin)

        assert calls[0] == 2
        assert bak_summary["generation"] == 2
        assert not Path(f"{rot_bak}.tmp").exists()
        cur_json = json.loads(Path(f"{rot_bak}.current.json").read_text(encoding="utf-8"))
        assert cur_json["active_generation"] == 2
        assert cur_json["sha256"] == bak_summary["sha256"]

        # Second seal_jws IS NOT NULL across retry fails closed and cleans up .tmp
        monkeypatch.setattr(
            r_store,
            "_acquire_active_backup_pin",
            lambda _t=5.0: ("need_cutover", 2, r_store._active_db_path, r_store._store_id),
        )
        with pytest.raises(KestDeniedError) as exc_retry2:
            await r_store.backup_live_state(tmp_path / "backups" / "fail_bak.db")
        assert exc_retry2.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
        assert not (tmp_path / "backups" / "fail_bak.db.tmp").exists()
        monkeypatch.setattr(r_store, "_acquire_active_backup_pin", orig_pin)

        # acknowledge_archived: rejects active generation & bad sha256, unlinks gen-1, idempotent False
        gen1_seg = tmp_path / "rot.db.segments" / "gen-000001.db"
        gen1_sha = hashlib.sha256(gen1_seg.read_bytes()).hexdigest()
        with pytest.raises(ValueError, match="active or future"):
            await r_store.acknowledge_archived(2, gen1_sha)
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            await r_store.acknowledge_archived(1, "0" * 64)
        assert await r_store.acknowledge_archived(1, gen1_sha) is True
        assert not gen1_seg.exists()
        assert await r_store.acknowledge_archived(1, gen1_sha) is False
    finally:
        await r_store.close()

    # Cold-PVC restore from rot_bak + .current.json clamps tailer_cursor (9 -> 2, rowid=0)
    restored_db = tmp_path / "restored" / "kest.db"
    restored_seg_dir = tmp_path / "restored" / "kest.db.segments"
    restored_seg_dir.mkdir(parents=True)
    cur_meta = json.loads(Path(f"{rot_bak}.current.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(rot_bak.read_bytes()).hexdigest() == cur_meta["sha256"]
    (restored_seg_dir / cur_meta["active_file"]).write_bytes(rot_bak.read_bytes())
    (restored_seg_dir / "CURRENT").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "active_generation": cur_meta["active_generation"],
                "active_file": cur_meta["active_file"],
                "store_id": cur_meta["store_id"],
            }
        ),
        encoding="utf-8",
    )
    restored_store = SqliteCoalescedStore(
        restored_db,
        rotation=RotationConfig(
            segment_max_bytes=32 * 1024,
            soft_max_disk_bytes=128 * 1024,
            max_disk_bytes=256 * 1024,
            drain_headroom_bytes=32 * 1024,
            store_id=cur_meta["store_id"],
        ),
    )
    await restored_store.initialize()
    try:
        cursor_row = await restored_store._on_worker(
            lambda: (
                restored_store._ensure_conn_sync()
                .execute(
                    "SELECT last_generation, last_rowid FROM tailer_cursor WHERE sink_name = 'siem-a'"
                )
                .fetchone()
            )
        )
        assert cursor_row == (2, 0)
    finally:
        await restored_store.close()


def test_identity_utf8_limits_store_id_and_archive_path_sanitization(tmp_path: Path) -> None:
    # UTF-8 > 256 bytes (including multi-byte characters) and whitespace rejected
    for bad in ("", "   ", "a" * 257, "é" * 129):
        with pytest.raises(ValueError, match="agent_id"):
            SqliteCoalescedStore(tmp_path / "x.db", agent_id=bad)
        with pytest.raises(ValueError, match="worker_instance_id"):
            SqliteCoalescedStore(tmp_path / "x.db", worker_instance_id=bad)

    st = SqliteCoalescedStore(tmp_path / "ok.db")
    for bad in ("", "   ", "a" * 257, "é" * 129):
        with pytest.raises(ValueError, match="agent_id"):
            st.configure_identity(bad)
        with pytest.raises(ValueError, match="worker_instance_id"):
            st.configure_identity("valid-agent", worker_instance_id=bad)
    st._executor.shutdown(wait=True)

    # RotationConfig store_id validation
    assert RotationConfig(store_id="svc.tmp").store_id == "svc.tmp"
    for bad_sid in ("", ".", "..", "svc.", "../escape", "a" * 65):
        with pytest.raises(ValueError, match="store_id"):
            RotationConfig(store_id=bad_sid)

    # format_archive_name path traversal & timestamp fallback
    name = format_archive_name(
        agent_id="../../etc/passwd",
        store_id="..",
        generation=7,
        min_created_at_utc=None,
        sealed_at_utc=1_700_000_999,
        sha256="ABCDEF0123456789" * 4,
    )
    assert ".." not in name
    assert not any(seg in ("", ".", "..") for seg in name.split("/"))
    assert name.endswith("/unknown/unknown-gen-000007-1700000999-abcdef01.db")
    assert sanitize_archive_component(".") == "unknown"
    assert sanitize_archive_component("..") == "unknown"
    assert sanitize_archive_component("svc.tmp") == "svc.tmp"


# ---------------------------------------------------------------------------
# 6. CUJ 4: Expired Session Sealing, victim-sess, Skew, Caps & Deadlock-Free close()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cuj4_expired_session_sealing_skew_victim_sess_and_caps(tmp_path: Path) -> None:
    env = _make_signed_env()
    now = [1_700_000_000]
    tel, span_exp, _mr = _make_otel_harness()
    archive_dir = tmp_path / "archive"
    sink = RecordingArchiveSink(archive_dir)
    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        segment_max_entries=3,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.1,
    )
    store = SqliteCoalescedStore(
        db_path := tmp_path / "cuj4.db",
        rotation=rot,
        archive_sink=sink,
        session_ttl_seconds=100,
        custom_tombstone_ttl_seconds=500,
        max_unpersisted_handoff_heads=2,
        max_tombstone_rows=4,
        telemetry=tel,
    )
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
            telemetry=tel,
        )

        # 1. Tainted generated session expires -> pruned -> rotated & unlinked -> cannot resurrect!
        s_tainted = rt.new_session()
        async with rt.guard(s_tainted, "read_pub", {}):
            pass

        # Advance past TTL=100; run a new session call to trigger lazy_prune + rotation + archive
        now[0] += 150
        s_fresh = rt.new_session()
        async with rt.guard(s_fresh, "read_pub", {}):
            pass
        await store.rotate_now(now_utc=now[0])
        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)

        span_exp.clear()
        with pytest.raises(KestDeniedError) as exc_resurrect:
            async with rt.guard(s_tainted, "send_ext", {"leak": "secret"}):
                pass
        assert exc_resurrect.value.code == DenialCode.SESSION_LOCKED
        assert "SESSION_LOCKED" in str(exc_resurrect.value)
        aborted_spans = span_exp.get_finished_spans()
        assert aborted_spans
        assert aborted_spans[-1].attributes is not None
        assert aborted_spans[-1].attributes["kest.denial_code"] == "SESSION_LOCKED"
        assert aborted_spans[-1].attributes["kest.decision"] == "Deny"

        # 2. Forged future-dated HandoffIn rejected by MAX_FUTURE_CLOCK_SKEW_SECONDS without poisoning watermark
        wm_before = await store._on_worker(
            lambda: store._make_tx_backend(store._ensure_conn_sync()).get_max_pruned_created_utc()
        )
        base_lin = await rt.handoff_out(
            s_fresh, child_scope_id="child-1", subject_agent_id="agent-a"
        )
        lin_claims = _extract_unverified_jws_payload(base_lin)
        assert lin_claims is not None
        future_sid = f"sess-{now[0] + 9999:010d}-{'a' * 32}"
        lin_claims["session_id"] = future_sid
        forged_future_lin = kest_kernel.sign_jws_jcs(
            "application/kest-lineage+jws",
            "w1",
            "EdDSA",
            env["w_signer"].private_pkcs8_pem,
            json.dumps(lin_claims),
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
        bad_pop = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        with pytest.raises(KestDeniedError) as exc_future:
            await rt.handoff_in(
                target_aud="wrong-aud",
                request_sha256=req_sha,
                lineage_jws=forged_future_lin,
                pop_jws=bad_pop,
            )
        assert exc_future.value.code == DenialCode.SESSION_LOCKED
        assert await store.read_session_entries(future_sid) == []

        # 3. victim-sess unpersisted handoff DENY survives rotation without duplicate seq=0 AND
        #    pruning expired unpersisted_handoff_heads NEVER tombstones victim-sess or bumps watermark!
        for vid in ("victim-sess", "victim-sess-2"):
            vc = dict(lin_claims)
            vc["session_id"] = vid
            vlin = kest_kernel.sign_jws_jcs(
                "application/kest-lineage+jws",
                "w1",
                "EdDSA",
                env["w_signer"].private_pkcs8_pem,
                json.dumps(vc),
            )
            with pytest.raises(KestDeniedError) as exc_v:
                await rt.handoff_in(
                    target_aud="wrong-aud",
                    request_sha256=req_sha,
                    lineage_jws=vlin,
                    pop_jws=bad_pop,
                )
            assert exc_v.value.code == DenialCode.MANIFEST_POP_FAILED

        # max_unpersisted_handoff_heads=2 is now saturated -> 3rd unseen denied HandoffIn fails closed!
        vc3 = dict(lin_claims)
        vc3["session_id"] = "victim-sess-3"
        vlin3 = kest_kernel.sign_jws_jcs(
            "application/kest-lineage+jws",
            "w1",
            "EdDSA",
            env["w_signer"].private_pkcs8_pem,
            json.dumps(vc3),
        )
        with pytest.raises(KestDeniedError) as exc_cap_uh:
            await rt.handoff_in(
                target_aud="wrong-aud",
                request_sha256=req_sha,
                lineage_jws=vlin3,
                pop_jws=bad_pop,
            )
        assert exc_cap_uh.value.code == DenialCode.SESSION_LOCKED
        assert await store.read_session_entries("victim-sess-3") == []

        # Rotate across generation while victim-sess is still active in unpersisted_handoff_heads:
        # legitimate start on victim-sess-2 continues at seq=1, 2 (zero duplicate seq=0!)
        await store.rotate_now(now_utc=now[0])
        s_v2 = rt.new_session("victim-sess-2")
        async with rt.guard(s_v2, "read_pub", {}):
            pass
        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)
        all_v2_jws: list[str] = []
        for db_f in [*sink.archived_files, store._active_db_path]:
            uri = f"{db_f.resolve().as_uri()}?mode=ro"
            with contextlib.closing(sqlite3.connect(uri, uri=True)) as rc:
                rows = rc.execute(
                    "SELECT jws_compact FROM ledger_entries "
                    "WHERE session_id = 'victim-sess-2' ORDER BY seq ASC"
                ).fetchall()
                all_v2_jws.extend(str(r[0]) for r in rows)
        v2_claims = [_extract_unverified_jws_payload(j) for j in all_v2_jws]
        assert [c["seq"] for c in v2_claims if c is not None] == [0, 1, 2]
        v2_verify = json.loads(kest_kernel.verify_ledger_chain(str(env["trust"]), all_v2_jws, []))
        assert v2_verify["merkle_verified"] is True

        # Now expire victim-sess's unpersisted_handoff_head and prune + unlink its old segment:
        # victim-sess MUST NOT be tombstoned!
        now[0] += 150
        await store.rotate_now(now_utc=now[0])
        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)

        wm_after = await store._on_worker(
            lambda: store._make_tx_backend(store._ensure_conn_sync()).get_max_pruned_created_utc()
        )
        assert wm_after >= wm_before

        s_victim_clean = rt.new_session("victim-sess")
        async with rt.guard(s_victim_clean, "read_pub", {}):
            pass
        async with rt.guard(rt.new_session("extra-custom-for-cap"), "read_pub", {}):
            pass

        # Advance +110s: s_tainted (+350s) expires, while s_fresh (+500s), victim-sess-2 (+800s),
        # victim-sess (+910s), and extra-custom-for-cap (+910s) == 4 active tombstones == max_tombstone_rows=4!
        now[0] += 110
        await store.rotate_now(now_utc=now[0])

        # 4. Tiered tombstone TTLs & max_tombstone_rows=4 saturation on custom opaque IDs:
        with pytest.raises(KestDeniedError) as exc_tomb_sat:
            async with rt.guard(rt.new_session("brand-new-custom-id"), "read_pub", {}):
                pass
        assert exc_tomb_sat.value.code == DenialCode.LEDGER_WRITE_FAILED

        # Generated session IDs are STILL allowed even when session_tombstones is saturated!
        async with rt.guard(rt.new_session(), "read_pub", {}):
            pass

        # Custom session victim-sess-2 remains tombstoned at +150s more (+260s < custom_tombstone_ttl_seconds=500)
        # even after generated 2*TTL (200s) has expired!
        now[0] += 150
        with pytest.raises(KestDeniedError) as exc_custom_tomb:
            async with rt.guard(rt.new_session("victim-sess-2"), "read_pub", {}):
                pass
        assert exc_custom_tomb.value.code == DenialCode.SESSION_LOCKED
    finally:
        await store.close()

    # Reopen store with MUCH LARGER session_ttl_seconds=86_400: max_pruned_created_utc STILL blocks s_tainted!
    store_big_ttl = SqliteCoalescedStore(db_path, rotation=rot, session_ttl_seconds=86_400)
    await store_big_ttl.initialize()
    try:
        rt_big = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store_big_ttl),
            clock=lambda: now[0],
        )
        with pytest.raises(KestDeniedError) as exc_still_sealed:
            async with rt_big.guard(s_tainted, "read_pub", {}):
                pass
        assert exc_still_sealed.value.code == DenialCode.SESSION_LOCKED
    finally:
        await store_big_ttl.close()

    # InMemoryCoalescedStore rollback parity for tombstones & max_pruned_created_utc
    mem_store = InMemoryCoalescedStore(session_ttl_seconds=10)
    mem_rt = KestRuntime.from_bundle(
        str(env["trust"]),
        str(env["m_jws"]),
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(mem_store),
        clock=lambda: now[0],
    )
    ms = mem_rt.new_session()
    async with mem_rt.guard(ms, "read_pub", {}):
        pass
    now[0] += 20

    def _prune_then_abort(b: Any) -> None:
        b.lazy_prune(now[0])
        raise RuntimeError("abort tx")

    with pytest.raises(RuntimeError):
        await mem_store._run_in_tx(_prune_then_abort)
    assert ms.session_id in mem_store._sessions
    assert ms.session_id not in mem_store._session_tombstones


@pytest.mark.asyncio
async def test_deadlock_free_close_with_background_worker_flushing_on_worker(
    tmp_path: Path,
) -> None:
    """Verify close() drains background tasks BEFORE acquiring _async_lock so final flushes never deadlock."""
    env = _make_signed_env()
    db_path = tmp_path / "close_deadlock.db"

    class HangingSink:
        async def archive_segment(self, artifact: SegmentArtifact) -> bool:
            del artifact
            await asyncio.sleep(60.0)
            return False

    class FakeTailerFlushingOnStop:
        def __init__(self, target_store: SqliteCoalescedStore) -> None:
            self._store = target_store
            self.flushed = False

        def wake(self) -> None:
            return None

        async def stop(self, timeout_seconds: float) -> None:
            del timeout_seconds
            # Must acquire store._async_lock via _persist_tailer_cursor without deadlocking!
            self.flushed = await self._store._persist_tailer_cursor(
                "fake-siem", 1, 1, 1_700_000_000
            )

    rot = RotationConfig(
        segment_max_bytes=32 * 1024,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
    )
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        archive_sink=HangingSink(),
        agent_id="agent-a",
        segment_signer=make_segment_signer(env["l_signer"]),
        clock=lambda: 1_700_000_000,
    )
    await store.initialize()
    fake_tailer = FakeTailerFlushingOnStop(store)
    store._tailer = cast(Any, fake_tailer)
    await store.rotate_now(now_utc=1_700_000_010)
    await asyncio.sleep(0.05)  # let ArchiveWorker enter HangingSink.archive_segment

    # close() cancels the hanging ArchiveWorker after timeout and runs FakeTailer.stop()
    # (which flushes tailer_cursor via _on_worker without deadlocking!)
    await asyncio.wait_for(store.close(timeout_seconds=0.15), timeout=3.0)
    assert fake_tailer.flushed is True
    assert store._dir_lock is None
    # Idempotent second close()
    await store.close(timeout_seconds=0.1)


# ---------------------------------------------------------------------------
# 7. Sub-Threshold v2.0 Upgrade, All Coordinator Aborted Spans & 4 DENY Paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_subthreshold_v20_upgrade_stays_on_gen1_and_cutover_handle_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sub-threshold migrated v2.0 DB stays on gen-000001.db across commits until threshold is met."""
    env = _make_signed_env()
    db_path = tmp_path / "small_v20.db"
    archive_dir = tmp_path / "archive"
    _create_legacy_v20_db(db_path, env, pad_bytes=0)
    orig_bytes = db_path.read_bytes()
    assert len(orig_bytes) < 512 * 1024

    sink = RecordingArchiveSink(archive_dir)
    rot = RotationConfig(
        segment_max_bytes=512 * 1024,
        segment_max_entries=5,
        segment_max_age_seconds=3_600,
        soft_max_disk_bytes=2 * 1024 * 1024,
        max_disk_bytes=4 * 1024 * 1024,
        drain_headroom_bytes=64 * 1024,
        disk_check_interval_commits=1,
        archive_retry_base_seconds=0.05,
        archive_retry_max_seconds=0.1,
    )
    store = SqliteCoalescedStore(db_path, rotation=rot, archive_sink=sink)
    await store.initialize()
    try:
        assert store.health_status()["active_generation"] == 1
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_050,
        )
        # Allow any post-wire background check to settle; must remain on gen-000001.db
        await asyncio.sleep(0.05)
        assert store.health_status()["active_generation"] == 1

        # 1st tool call adds 2 entries (1 legacy + 2 new = 3 < segment_max_entries=5, < 512 KB):
        # MUST stay on gen-000001.db without premature rotation!
        s_leg = rt.new_session("legacy-sess")
        async with rt.guard(s_leg, "crm_a", {"step": 1}):
            pass
        assert store.health_status()["active_generation"] == 1
        assert len(sink.archived_files) == 0

        # 2nd tool call adds 2 more entries (3 + 2 = 5 == segment_max_entries=5) -> rotates to gen-2!
        async with rt.guard(s_leg, "crm_a", {"step": 2}):
            pass
        for _ in range(40):
            if store.health_status()["unarchived_segments"] == 0:
                break
            await asyncio.sleep(0.02)
        assert store.health_status()["active_generation"] == 2
        assert len(sink.archived_files) == 1
        assert db_path.read_bytes() == orig_bytes

        # Unlinking an already-unlinked generation returns (False, None) without polluting last_archive_error
        unlinked, err = await asyncio.to_thread(store.unlink_archived_segment_sync, 1)
        assert (unlinked, err) == (False, None)
        assert store.health_status()["last_archive_error"] is None

        # Simulate transient Step 8 new_conn pragma failure after CURRENT flips to gen-3:
        # closes new_conn cleanly on Windows (zero WinError 32) and recovers from CURRENT on next call!
        orig_pragmas = store._apply_active_pragmas_sync

        def _fail_once(conn: sqlite3.Connection) -> None:
            raise sqlite3.OperationalError("simulated Step 8 pragma failure")

        monkeypatch.setattr(store, "_apply_active_pragmas_sync", _fail_once)
        with pytest.raises(sqlite3.OperationalError, match="Step 8 pragma failure"):
            await store.rotate_now(now_utc=1_700_000_060)
        assert store._conn is None
        assert store._pending_cutover is False
        assert store.health_status()["active_generation"] == 3

        monkeypatch.setattr(store, "_apply_active_pragmas_sync", orig_pragmas)
        async with rt.guard(s_leg, "crm_a", {"step": 3}):
            pass
        assert store._conn is not None
        assert store.health_status()["active_generation"] == 3
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_coordinator_session_locked_aborted_spans_across_all_read_and_commit_paths(
    tmp_path: Path,
) -> None:
    """Verify SESSION_LOCKED pass-through, formatted str(exc), and annotate_aborted_eval_span across
    commit_tool_response, commit_handoff_out, commit_handoff_in, and commit_result_return (read & commit).
    """
    env = _make_signed_env()
    now = [1_700_000_000]
    tel, span_exp, metric_reader = _make_otel_harness()

    class ControllableStore(SqliteCoalescedStore):
        def __init__(self, path: Path) -> None:
            super().__init__(path, session_ttl_seconds=100)
            self.fail_watermark_locked = False
            self.fail_commit_precall_locked = False
            self.fail_commit_post_locked = False
            self.fail_commit_handoff_kinds: set[str] = set()

        async def get_epoch_watermarks(self) -> tuple[int, int]:
            if self.fail_watermark_locked:
                raise KestDeniedError(DenialCode.SESSION_LOCKED, "", "", "watermark read locked")
            return await super().get_epoch_watermarks()

        async def commit_precall_reservation(self, *args: Any, **kwargs: Any) -> Any:
            if self.fail_commit_precall_locked:
                raise KestDeniedError(DenialCode.SESSION_LOCKED, "", "", "precall commit locked")
            return await super().commit_precall_reservation(*args, **kwargs)

        async def commit_post_response(self, *args: Any, **kwargs: Any) -> Any:
            if self.fail_commit_post_locked:
                raise KestDeniedError(DenialCode.SESSION_LOCKED, "", "", "post commit locked")
            return await super().commit_post_response(*args, **kwargs)

        async def commit_handoff_or_return(self, *args: Any, **kwargs: Any) -> Any:
            ak = str(kwargs.get("action_kind", ""))
            if ak in self.fail_commit_handoff_kinds:
                raise KestDeniedError(DenialCode.SESSION_LOCKED, "", "", f"{ak} commit locked")
            return await super().commit_handoff_or_return(*args, **kwargs)

    store = ControllableStore(tmp_path / "coord_spans.db")
    await store.initialize()
    try:
        coord = CoalescedCommitCoordinator(store)
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=coord,
            clock=lambda: now[0],
            telemetry=tel,
        )

        def _assert_aborted_locked(exc_val: KestDeniedError, expected_kind: str) -> None:
            assert exc_val.code == DenialCode.SESSION_LOCKED
            assert exc_val.entry_id.startswith("ent-")
            assert len(exc_val.trace_id) == 32 and exc_val.trace_id != "0" * 32
            assert (
                str(exc_val)
                == f"SESSION_LOCKED (entry_id={exc_val.entry_id}, trace_id={exc_val.trace_id})"
            )
            spans = span_exp.get_finished_spans()
            assert spans
            attrs = spans[-1].attributes
            assert attrs is not None
            assert attrs["kest.denial_code"] == "SESSION_LOCKED"
            assert attrs["kest.decision"] == "Deny"
            assert attrs["kest.event_kind"] == expected_kind
            assert attrs["kest.entry_id"] == exc_val.entry_id

        # Prepare an active parent + child scope session and a captured permit for commit_tool_response
        s_exp = rt.new_session("s-will-expire")
        captured_permits: list[Any] = []
        async with rt.guard(s_exp, "read_pub", {}) as p_ok:
            captured_permits.append(p_ok)
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
        lin_exp = await rt.handoff_out(
            s_exp, child_scope_id="child-exp", subject_agent_id="agent-a"
        )
        pop_exp = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        s_child_exp = await rt.handoff_in(
            target_aud="svc", request_sha256=req_sha, lineage_jws=lin_exp, pop_jws=pop_exp
        )

        # --- A. READ PATHS (expired session in table -> get_snapshot raises SESSION_LOCKED) ---
        now[0] += 150  # s-will-expire is now expired (expires_at < now_utc) with 0 inflight!

        # 1. commit_tool_response READ path
        span_exp.clear()
        with pytest.raises(KestDeniedError) as exc_tr_read:
            await coord.commit_tool_response(
                rt.ring.current,
                rt.ring.current_meta,
                s_exp,
                captured_permits[0],
                "read_pub",
                rt._entry_signer,
                b"{}",
                now_utc=now[0],
                telemetry=tel,
                local_agent_id="agent-a",
            )
        _assert_aborted_locked(exc_tr_read.value, "ToolCall")

        # 2. commit_handoff_out READ path
        span_exp.clear()
        with pytest.raises(KestDeniedError) as exc_ho_read:
            await rt.handoff_out(s_exp, child_scope_id="c2", subject_agent_id="agent-a")
        _assert_aborted_locked(exc_ho_read.value, "HandoffOut")

        # 3. commit_result_return READ path (get_snapshot)
        span_exp.clear()
        with pytest.raises(KestDeniedError) as exc_rr_read:
            await rt.result_return(s_child_exp, parent_scope_id="root", payload={"ok": True})
        _assert_aborted_locked(exc_rr_read.value, "ResultReturn")

        # Prune s-will-expire into session_tombstones so commit_handoff_in READ path hits tombstone!
        s_live = rt.new_session("s-live")
        async with rt.guard(s_live, "read_pub", {}) as p_live:
            live_permit = p_live
        lin_live = await rt.handoff_out(
            s_live, child_scope_id="child-live", subject_agent_id="agent-a"
        )
        pop_live = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        s_child_live = await rt.handoff_in(
            target_aud="svc", request_sha256=req_sha, lineage_jws=lin_live, pop_jws=pop_live
        )

        # 4. commit_handoff_in READ path (tombstoned s-will-expire)
        pop_for_tomb = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        span_exp.clear()
        with pytest.raises(KestDeniedError) as exc_hi_read:
            await rt.handoff_in(
                target_aud="svc",
                request_sha256=req_sha,
                lineage_jws=lin_exp,
                pop_jws=pop_for_tomb,
            )
        _assert_aborted_locked(exc_hi_read.value, "HandoffIn")

        # 5. execute_tool_call WATERMARK READ path (unseen session fetches watermarks)
        s_unseen_wm = rt.new_session("s-unseen-wm")
        store.fail_watermark_locked = True
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_rr_wm:
                async with rt.guard(s_unseen_wm, "read_pub", {}):
                    pass
            _assert_aborted_locked(exc_rr_wm.value, "ToolCall")
        finally:
            store.fail_watermark_locked = False

        # --- B. COMMIT PATHS (read succeeds, commit raises SESSION_LOCKED) ---
        # 1. execute_tool_call COMMIT path
        store.fail_commit_precall_locked = True
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_tc_commit:
                async with rt.guard(s_live, "read_pub", {}):
                    pass
            _assert_aborted_locked(exc_tc_commit.value, "ToolCall")
        finally:
            store.fail_commit_precall_locked = False

        # 2. commit_tool_response COMMIT path
        store.fail_commit_post_locked = True
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_tr_commit:
                await coord.commit_tool_response(
                    rt.ring.current,
                    rt.ring.current_meta,
                    s_live,
                    live_permit,
                    "read_pub",
                    rt._entry_signer,
                    b"{}",
                    now_utc=now[0],
                    telemetry=tel,
                    local_agent_id="agent-a",
                )
            _assert_aborted_locked(exc_tr_commit.value, "ToolCall")
        finally:
            store.fail_commit_post_locked = False

        # 3. commit_handoff_out COMMIT path
        store.fail_commit_handoff_kinds.add("HandoffOut")
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_ho_commit:
                await rt.handoff_out(s_live, child_scope_id="c3", subject_agent_id="agent-a")
            _assert_aborted_locked(exc_ho_commit.value, "HandoffOut")
        finally:
            store.fail_commit_handoff_kinds.clear()

        # 4. commit_handoff_in COMMIT path
        lin_unseen = await rt.handoff_out(s_live, child_scope_id="c4", subject_agent_id="agent-a")
        claims_u = _extract_unverified_jws_payload(lin_unseen)
        assert claims_u is not None
        claims_u["session_id"] = rt.new_session().session_id
        lin_u_signed = kest_kernel.sign_jws_jcs(
            "application/kest-lineage+jws",
            "w1",
            "EdDSA",
            env["w_signer"].private_pkcs8_pem,
            json.dumps(claims_u),
        )
        pop_u = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        store.fail_commit_handoff_kinds.add("HandoffIn")
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_hi_commit:
                await rt.handoff_in(
                    target_aud="svc",
                    request_sha256=req_sha,
                    lineage_jws=lin_u_signed,
                    pop_jws=pop_u,
                )
            _assert_aborted_locked(exc_hi_commit.value, "HandoffIn")
        finally:
            store.fail_commit_handoff_kinds.clear()

        # 5. commit_result_return COMMIT path
        store.fail_commit_handoff_kinds.add("ResultReturn")
        try:
            span_exp.clear()
            with pytest.raises(KestDeniedError) as exc_rr_commit:
                await rt.result_return(s_child_live, parent_scope_id="root", payload={"ok": True})
            _assert_aborted_locked(exc_rr_commit.value, "ResultReturn")
        finally:
            store.fail_commit_handoff_kinds.clear()

        # Policy denial SESSION_LOCKED must NEVER increment kest_store_errors_total!
        metrics_map = _read_metrics_map(metric_reader)
        assert metrics_map.get("kest_store_errors_total", []) == []
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_spoofed_handoff_in_blocked_across_all_four_persist_false_deny_paths(
    tmp_path: Path,
) -> None:
    """Verify spoofed HandoffIn on tombstoned and < now_utc - 2*TTL IDs raises SESSION_LOCKED
    with zero seq=0 DENY rows across all 4 persist_session=False DENY branches:
    1) effect.decision == 'Deny'
    2) BUNDLE_ROLLBACK_DETECTED
    3) CHINESE_WALL_CONFLICT
    4) TOKEN_ROLLBACK_DETECTED
    """
    from dataclasses import replace

    from kest_runtime.coordinator import _genesis_snapshot
    from kest_runtime.stores._engine import _guard_unpersisted_handoff_deny, _snapshot_to_stored

    env = _make_signed_env()
    now = [1_700_000_000]
    store = SqliteCoalescedStore(tmp_path / "deny_paths.db", session_ttl_seconds=100)
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
        )
        bundle = rt.ring.current
        meta = rt.ring.current_meta
        local_limits = json.loads(bundle.charter_effective_limits_json("agent-a"))
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")

        # Seed an authenticated custom session with Client_A COI lock, mint a real lineage, then expire & prune it!
        s_seed = rt.new_session("tomb-custom-id")
        async with rt.guard(s_seed, "crm_a", {}):
            pass
        seed_lineage = await rt.handoff_out(
            s_seed, child_scope_id="sub-1", subject_agent_id="agent-a"
        )
        base_claims = _extract_unverified_jws_payload(seed_lineage)
        assert base_claims is not None
        assert base_claims["coi_locks"] == {"clients": "Client_A"}

        # Consume a known PoP JTI on a separate live session so we can trigger TOKEN_ROLLBACK_DETECTED
        s_pop_holder = rt.new_session("pop-holder")
        lin_holder = await rt.handoff_out(
            s_pop_holder, child_scope_id="sub-h", subject_agent_id="agent-a"
        )
        now[0] += 150  # expires "tomb-custom-id"
        reused_pop = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", bundle.manifest_digest, req_sha, now[0]
        )
        # HandoffIn on a fresh unseen ID consumes reused_pop's JTI AND prunes "tomb-custom-id" into tombstones!
        hc = _extract_unverified_jws_payload(lin_holder)
        assert hc is not None
        hc["session_id"] = rt.new_session().session_id
        lin_consume = kest_kernel.sign_jws_jcs(
            "application/kest-lineage+jws",
            "w1",
            "EdDSA",
            env["w_signer"].private_pkcs8_pem,
            json.dumps(hc),
        )
        await rt.handoff_in(
            target_aud="svc",
            request_sha256=req_sha,
            lineage_jws=lin_consume,
            pop_jws=reused_pop,
        )

        # Delete historical rows of tomb-custom-id? No — for tomb-custom-id we want a tombstoned ID
        # with 0 local ledger rows (simulating post-rotation/unlink)! Seed a tombstoned ID with 0 rows:
        tomb_zero_rows = "tomb-rotated-out"
        await store._on_worker(
            lambda: store._run_in_tx_sync(
                lambda b: b.insert_session_tombstone(tomb_zero_rows, now[0], now[0] + 500)
            )
        )

        def _make_lineage_for(sid: str) -> str:
            c = dict(base_claims)
            c["session_id"] = sid
            c["iat"] = now[0] - 5
            c["exp"] = now[0] + 295
            return kest_kernel.sign_jws_jcs(
                "application/kest-lineage+jws",
                "w1",
                "EdDSA",
                env["w_signer"].private_pkcs8_pem,
                json.dumps(c),
            )

        async def _eval_handoff_effect(sid: str, *, aud: str, pop_jws: str) -> tuple[Any, Any]:
            lin_jws = _make_lineage_for(sid)
            snap = _genesis_snapshot(
                local_agent_id="agent-a",
                session_id=sid,
                scope_id="sub-1",
                bundle=bundle,
                max_bundle_epoch=10,
                max_revocation_epoch=10,
                include_root_tree=False,
            )
            ev = json.dumps(
                {
                    "kind": "HandoffIn",
                    "entry_id": "ent-eval",
                    "target_aud": aud,
                    "expected_pop_sha256": req_sha,
                    "lineage_jws": lin_jws,
                    "local_charter_limits": local_limits,
                }
            )
            pr = json.dumps(
                {
                    "pop_jws": pop_jws,
                    "max_bundle_epoch": 10,
                    "max_revocation_epoch": 10,
                    "pop_jti_consumed": False,
                }
            )
            eff = bundle.evaluate(now[0], json.dumps(snap.__dict__, default=list), ev, pr)
            return snap, eff

        # Build valid fresh PoP for Allow effects
        fresh_pop = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", bundle.manifest_digest, req_sha, now[0]
        )

        # Positive sanity check on LIVE TTL..2*TTL unseen generated IDs (now - 150, within 2*100=200s):
        # confirms each of the 4 setups genuinely reaches its exact persist_session=False DENY branch!
        live_sids = [f"sess-{now[0] - 150:010d}-{i:032x}" for i in range(1, 5)]

        # Branch 1 positive: effect.decision == "Deny" (wrong aud -> MANIFEST_POP_FAILED)
        snap1, eff_deny = await _eval_handoff_effect(
            live_sids[0], aud="wrong-aud", pop_jws=fresh_pop
        )
        assert eff_deny.decision == "Deny"
        res1, _, _ = await store.commit_handoff_or_return(
            snap1,
            eff_deny,
            rt._entry_signer,
            now[0],
            entry_id="ent-pos-1",
            scope_id="sub-1",
            action_kind="HandoffIn",
            payload_sha256="0" * 64,
            bundle_epoch=10,
            revocation_epoch=10,
            manifest_digest=bundle.manifest_digest,
            enforcement_mode="enforce",
            zone_to_coi=meta.zone_to_coi,
        )
        assert res1.denial_code == DenialCode.MANIFEST_POP_FAILED.value

        # Branch 3 positive: CHINESE_WALL_CONFLICT (Allow effect adding Client_A vs snap observed Client_B)
        snap3_base, eff_allow_coi = await _eval_handoff_effect(
            live_sids[2], aud="svc", pop_jws=fresh_pop
        )
        assert eff_allow_coi.decision == "Allow"
        snap3_conflict = replace(snap3_base, observed_zones=["Client_B"])
        res3, _, _ = await store.commit_handoff_or_return(
            snap3_conflict,
            eff_allow_coi,
            rt._entry_signer,
            now[0],
            entry_id="ent-pos-3",
            scope_id="sub-1",
            action_kind="HandoffIn",
            payload_sha256="0" * 64,
            bundle_epoch=10,
            revocation_epoch=10,
            manifest_digest=bundle.manifest_digest,
            enforcement_mode="enforce",
            zone_to_coi=meta.zone_to_coi,
        )
        assert res3.denial_code == DenialCode.CHINESE_WALL_CONFLICT.value

        # Branch 4 positive: TOKEN_ROLLBACK_DETECTED (Allow effect with already-consumed reused_pop JTI)
        snap4, eff_replayed_pop = await _eval_handoff_effect(
            live_sids[3], aud="svc", pop_jws=reused_pop
        )
        assert eff_replayed_pop.decision == "Allow"
        res4, _, _ = await store.commit_handoff_or_return(
            snap4,
            eff_replayed_pop,
            rt._entry_signer,
            now[0],
            entry_id="ent-pos-4",
            scope_id="sub-1",
            action_kind="HandoffIn",
            payload_sha256="0" * 64,
            bundle_epoch=10,
            revocation_epoch=10,
            manifest_digest=bundle.manifest_digest,
            enforcement_mode="enforce",
            zone_to_coi=meta.zone_to_coi,
        )
        assert res4.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED.value

        # Branch 2 positive: BUNDLE_ROLLBACK_DETECTED (bump store revocation watermark to 12 > 10)
        await store.update_epoch_watermarks(10, 12, now[0])
        snap2, eff_allow_rb = await _eval_handoff_effect(live_sids[1], aud="svc", pop_jws=fresh_pop)
        assert eff_allow_rb.decision == "Allow"
        res2, _, _ = await store.commit_handoff_or_return(
            snap2,
            eff_allow_rb,
            rt._entry_signer,
            now[0],
            entry_id="ent-pos-2",
            scope_id="sub-1",
            action_kind="HandoffIn",
            payload_sha256="0" * 64,
            bundle_epoch=10,
            revocation_epoch=10,
            manifest_digest=bundle.manifest_digest,
            enforcement_mode="enforce",
            zone_to_coi=meta.zone_to_coi,
        )
        assert res2.denial_code == DenialCode.BUNDLE_ROLLBACK_DETECTED.value

        # Now verify BOTH tombstoned AND expired (< now_utc - 2*TTL) IDs fail closed with SESSION_LOCKED
        # and write ZERO ledger entries across all 4 persist_session=False DENY scenarios!
        expired_2ttl_sids = [f"sess-{now[0] - 250:010d}-{i:032x}" for i in range(10, 14)]
        tomb_sids = [f"{tomb_zero_rows}-{i}" for i in range(4)]

        def _make_tomb_seeder(s: str) -> Any:
            return lambda: store._run_in_tx_sync(
                lambda b: b.insert_session_tombstone(s, now[0], now[0] + 500)
            )

        for tsid in tomb_sids:
            await store._on_worker(_make_tomb_seeder(tsid))

        for idx, bad_sid in enumerate([*tomb_sids, *expired_2ttl_sids]):
            kind_idx = idx % 4
            if kind_idx == 0:
                sn, ef = await _eval_handoff_effect(bad_sid, aud="wrong-aud", pop_jws=fresh_pop)
                rev_ep = 12
            elif kind_idx == 1:
                sn, ef = await _eval_handoff_effect(bad_sid, aud="svc", pop_jws=fresh_pop)
                rev_ep = 10  # < max_re=12 -> BUNDLE_ROLLBACK_DETECTED
            elif kind_idx == 2:
                sn_b, ef = await _eval_handoff_effect(bad_sid, aud="svc", pop_jws=fresh_pop)
                sn = replace(sn_b, observed_zones=["Client_B"])  # -> CHINESE_WALL_CONFLICT
                rev_ep = 12
            else:
                sn, ef = await _eval_handoff_effect(bad_sid, aud="svc", pop_jws=reused_pop)
                rev_ep = 12  # -> TOKEN_ROLLBACK_DETECTED

            with pytest.raises(KestDeniedError) as exc_bad:
                await store.commit_handoff_or_return(
                    sn,
                    ef,
                    rt._entry_signer,
                    now[0],
                    entry_id=f"ent-bad-{idx}",
                    scope_id="sub-1",
                    action_kind="HandoffIn",
                    payload_sha256="0" * 64,
                    bundle_epoch=10,
                    revocation_epoch=rev_ep,
                    manifest_digest=bundle.manifest_digest,
                    enforcement_mode="enforce",
                    zone_to_coi=meta.zone_to_coi,
                )
            assert exc_bad.value.code == DenialCode.SESSION_LOCKED
            assert await store.read_session_entries(bad_sid) == []

            # Also verify _guard_unpersisted_handoff_deny directly on _SqliteTxBackend
            def _make_guard_checker(target_snap: Any) -> Any:
                return lambda: store._run_in_tx_sync(
                    lambda b: _guard_unpersisted_handoff_deny(
                        b,
                        _snapshot_to_stored(target_snap, 100, now[0]),
                        is_new_unseen_chain=True,
                        session_ttl_seconds=100,
                        now_utc=now[0],
                        entry_id="ent-g",
                        trace_id="",
                    )
                )

            with pytest.raises(KestDeniedError) as exc_guard:
                await store._on_worker(_make_guard_checker(sn))
            assert exc_guard.value.code == DenialCode.SESSION_LOCKED
            assert await store.read_session_entries(bad_sid) == []
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_shared_store_bind_store_identity_flag(tmp_path: Path) -> None:
    env = _make_signed_env()
    manifest = dict(env["manifest"])
    manifest["agents"] = dict(manifest["agents"])
    manifest["agents"]["agent-b"] = dict(manifest["agents"]["agent-a"])
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", env["m_priv"], json.dumps(manifest)
    )
    now = [1_700_000_000]
    store = SqliteCoalescedStore(tmp_path / "shared.db")
    await store.initialize()
    try:
        KestRuntime.from_bundle(
            env["trust"],
            m_jws,
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
        )
        parent_signer = store._segment_signer
        assert store.agent_id == "agent-a"
        assert parent_signer is not None

        with pytest.raises(ValueError, match="cannot rebind"):
            KestRuntime.from_bundle(
                env["trust"],
                m_jws,
                env["p_jws"],
                agent_id="agent-b",
                workload_signer=env["w_signer"],
                ledger_signer=env["l_signer"],
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now[0],
            )

        alt_l_priv, _alt_l_pub = kest_kernel.generate_keypair("EdDSA")
        alt_l_signer = SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=alt_l_priv, issuer_id="other-svc"
        )
        child_rt = KestRuntime.from_bundle(
            env["trust"],
            m_jws,
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=alt_l_signer,
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
            bind_store_identity=False,
        )
        assert child_rt.agent_id == "agent-b"
        assert store.agent_id == "agent-a"
        assert store._segment_signer is parent_signer
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_coordinator_generic_store_exception_annotates_aborted_span(
    tmp_path: Path,
) -> None:
    env = _make_signed_env()
    now = [1_700_000_000]
    tel, span_exp, _metric_reader = _make_otel_harness()

    class ExplodingStore(SqliteCoalescedStore):
        def __init__(self, path: Path) -> None:
            super().__init__(path, session_ttl_seconds=100)
            self.fail_read = False
            self.fail_commit = False

        async def get_epoch_watermarks(self) -> tuple[int, int]:
            if self.fail_read:
                raise RuntimeError("boom read password=secret")
            return await super().get_epoch_watermarks()

        async def commit_precall_reservation(self, *args: Any, **kwargs: Any) -> Any:
            if self.fail_commit:
                raise RuntimeError("boom commit password=secret")
            return await super().commit_precall_reservation(*args, **kwargs)

    store = ExplodingStore(tmp_path / "exploding.db")
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
            telemetry=tel,
        )
        sess = rt.new_session("s-boom")

        store.fail_read = True
        with pytest.raises(KestDeniedError) as read_exc:
            async with rt.guard(sess, "read_pub", {}):
                pass
        assert read_exc.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
        assert isinstance(read_exc.value.__cause__, RuntimeError)
        assert "secret" not in read_exc.value.detail
        read_attrs = span_exp.get_finished_spans()[-1].attributes
        assert read_attrs is not None
        assert read_attrs["kest.decision"] == "Deny"
        assert read_attrs["kest.denial_code"] == "SESSION_STORE_UNAVAILABLE"
        assert read_attrs["kest.event_kind"] == "ToolCall"
        assert read_attrs["kest.entry_id"] == read_exc.value.entry_id

        store.fail_read = False
        store.fail_commit = True
        with pytest.raises(KestDeniedError) as commit_exc:
            async with rt.guard(sess, "read_pub", {}):
                pass
        assert commit_exc.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert isinstance(commit_exc.value.__cause__, RuntimeError)
        assert "secret" not in commit_exc.value.detail
        commit_attrs = span_exp.get_finished_spans()[-1].attributes
        assert commit_attrs is not None
        assert commit_attrs["kest.decision"] == "Deny"
        assert commit_attrs["kest.denial_code"] == "LEDGER_WRITE_FAILED"
        assert commit_attrs["kest.event_kind"] == "ToolCall"
        assert commit_attrs["kest.entry_id"] == commit_exc.value.entry_id
    finally:
        await store.close()
