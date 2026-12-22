from __future__ import annotations

import asyncio
import copy
import importlib.util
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
    SqliteCoalescedStore,
)
from kest_runtime.adapters.httpx_transport import create_kest_async_client

from tests.bdd.conftest import (
    EnterpriseKeys,
    FakeClock,
    MockSideEffectTracker,
    TelemetryCapture,
    assert_five_surfaces_allow,
    assert_five_surfaces_deny,
    build_manifest_dict,
    sign_bundles,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


async def _run_cli_async(*args: str) -> subprocess.CompletedProcess[str]:
    return await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.asyncio
async def test_UJ_DEV_02_kest_app_integrate_wrapping_existing_repo(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    # 1. Install shipped skills into a clean repo copy and assert kest-app-integrate skill exists
    repo_copy = tmp_path / "customer_repo"
    repo_copy.mkdir()
    inst = await _run_cli_async(
        "skills", "install", "--harness", "antigravity", "--dest", str(repo_copy)
    )
    assert inst.returncode == 0, inst.stderr + inst.stdout
    installed_skill = repo_copy / ".agents" / "skills" / "kest-app-integrate"
    assert (installed_skill / "SKILL.md").is_file()
    assert (installed_skill / "references" / "fastapi-httpx.md").is_file()
    assert (installed_skill / "references" / "langgraph.md").is_file()
    assert (installed_skill / "references" / "mcp-v2.md").is_file()

    # 2. Wrap sample app dispatchers (FastMCP, FastAPI KestMiddleware, KestToolNode, KestAsyncTransport)
    app_dir = repo_copy / "app_pkg"
    app_dir.mkdir()
    sample_dir = REPO_ROOT / "tests" / "fixtures" / "sample_unwrapped_app"
    (app_dir / "app.py").write_text(
        "from __future__ import annotations\n"
        "from collections.abc import Callable\n"
        "from typing import Any\n"
        "from fastapi import FastAPI\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime import KestRuntime\n"
        "from kest_runtime.adapters.fastapi import KestMiddleware\n"
        "from kest_runtime.adapters.httpx_transport import create_kest_async_client\n"
        "from kest_runtime.adapters.langgraph import KestToolNode\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "def build_app(\n"
        "    runtime: KestRuntime,\n"
        "    on_execute: Callable[[str], None] | None = None,\n"
        ") -> tuple[FastAPI, MCPServer, KestToolNode, Any]:\n"
        "    api = FastAPI(title='wrapped')\n"
        "    api.add_middleware(KestMiddleware, runtime=runtime)\n"
        "    client = create_kest_async_client(runtime)\n"
        "    srv = MCPServer('wrapped-mcp')\n"
        "    @srv.tool(name='read_email')\n"
        "    async def read_email(msg_id: str) -> dict[str, Any]:\n"
        "        if on_execute is not None:\n"
        "            on_execute('read_email')\n"
        "        return {'id': msg_id}\n"
        "    @srv.tool(name='read_client_a_memo')\n"
        "    async def read_client_a_memo(doc: str) -> dict[str, Any]:\n"
        "        if on_execute is not None:\n"
        "            on_execute('read_client_a_memo')\n"
        "        return {'doc': doc}\n"
        "    @srv.tool(name='send_email')\n"
        "    async def send_email(to: str, body: str) -> dict[str, Any]:\n"
        "        if on_execute is not None:\n"
        "            on_execute('send_email')\n"
        "        return {'to': to, 'bytes': len(body)}\n"
        "    wrap_fastmcp_server(srv, runtime)\n"
        "    node = KestToolNode(runtime, [read_email, read_client_a_memo, send_email])\n"
        "    return api, srv, node, client\n",
        encoding="utf-8",
    )
    (app_dir / "manifest.json").write_text(
        (sample_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (app_dir / "policy.cedar").write_text(
        (sample_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    inv_path = repo_copy / "kest-inventory.json"
    st = await _run_cli_async(
        "audit",
        "static",
        "--target",
        str(app_dir),
        "--manifest",
        str(app_dir / "manifest.json"),
        "--policy",
        str(app_dir / "policy.cedar"),
        "--inventory",
        str(inv_path),
        "--json",
    )
    assert st.returncode == 0, st.stderr + st.stdout
    st_json = json.loads(st.stdout)
    assert st_json["unwrapped_tools"] == 0
    assert st_json["unclassified_tools"] == 0
    assert inv_path.is_file()

    # 3. Exercise the wrapped build_app dispatchers live and verify all 5 observable deny surfaces
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    side_effects = MockSideEffectTracker()
    client: httpx.AsyncClient | None = None
    try:
        runtime = KestRuntime.from_bundle(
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
        spec = importlib.util.spec_from_file_location("_wrapped_app_mod", app_dir / "app.py")
        assert spec is not None and spec.loader is not None
        wrapped_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapped_mod)
        _api, _srv, node, client = wrapped_mod.build_app(runtime, on_execute=side_effects.record)

        sess = runtime.new_session("sess-uj-dev-02")
        await node._dispatch_one(sess, {"name": "read_email", "args": {"msg_id": "m1"}})
        clock.advance(1)
        await node._dispatch_one(sess, {"name": "read_client_a_memo", "args": {"doc": "d1"}})
        clock.advance(1)
        denied_exc: KestDeniedError | None = None
        try:
            await node._dispatch_one(
                sess,
                {"name": "send_email", "args": {"to": "evil@test", "body": "CANARY_DEV02"}},
            )
            pytest.fail("Expected KestDeniedError for Lethal Trifecta send_email")
        except KestDeniedError as exc:
            denied_exc = exc
        assert denied_exc is not None
        assert_five_surfaces_deny(
            llm_output=denied_exc.llm_message,
            error=denied_exc,
            expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=2,
            forbidden_leaks=("Client_A", "CANARY_DEV02", "kest:invariant:"),
            forbidden_db_substrings=("CANARY_DEV02",),
        )
    finally:
        if client is not None:
            await client.aclose()
        await store.close()


@pytest.mark.asyncio
async def test_UJ_DEV_03_catching_unwrapped_egress_leak_via_runtime_tripwire(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    sample_test = REPO_ROOT / "tests" / "fixtures" / "sample_unwrapped_app" / "test_app.py"
    bad = await _run_cli_async("audit", "runtime", "--", str(sample_test), "-q")
    assert bad.returncode != 0
    combined = bad.stdout + bad.stderr
    assert "EXECUTION_PERMIT_MISSING" in combined
    assert combined.count("tools.py:") >= 1

    # Also catch raw urllib.request.urlopen egress path in sample_unwrapped_app/tools.py
    urllib_test = tmp_path / "test_urllib_leak.py"
    urllib_test.write_text(
        f"import sys\nsys.path.insert(0, {str(REPO_ROOT)!r})\n"
        "from tests.fixtures.sample_unwrapped_app.tools import fetch_external_report\n"
        "def test_urllib_leak() -> None:\n"
        "    fetch_external_report(cmd_flag=False)\n",
        encoding="utf-8",
    )
    bad_url = await _run_cli_async("audit", "runtime", "--", str(urllib_test), "-q")
    assert bad_url.returncode != 0
    url_out = bad_url.stdout + bad_url.stderr
    assert "EXECUTION_PERMIT_MISSING" in url_out
    assert "tools.py:" in url_out

    # Wrapped file passes under kest audit runtime cleanly (subprocess tripwire test)
    wrapped_test = tmp_path / "test_wrapped_clean.py"
    wrapped_test.write_text(
        "from __future__ import annotations\n"
        "import json, pytest\n"
        "import httpx, kest_kernel\n"
        "from pathlib import Path\n"
        "from kest_devtools.keygen import run_dev_keygen\n"
        "from kest_devtools.templates import get_template_dir\n"
        "from kest_runtime import CoalescedCommitCoordinator, KestRuntime, SignerConfig, SqliteCoalescedStore\n"
        "from kest_runtime.adapters.httpx_transport import create_kest_async_client\n"
        "@pytest.mark.asyncio\n"
        "async def test_wrapped_transport_under_tripwire(tmp_path: Path) -> None:\n"
        "    keys = tmp_path / 'k'\n"
        "    run_dev_keygen(out_dir=keys, bundle_id='uj-dev-03', sign_dir=get_template_dir('research'))\n"
        "    store = SqliteCoalescedStore(tmp_path / 'kest.db')\n"
        "    await store.initialize()\n"
        "    class OkTransport(httpx.AsyncBaseTransport):\n"
        "        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:\n"
        "            return httpx.Response(200, content=b'ok', request=request)\n"
        "    async def pub_dns(_h: str, _p: int) -> list[str]:\n"
        "        return ['93.184.216.34']\n"
        "    try:\n"
        "        rt = KestRuntime.from_bundle(\n"
        "            (keys / 'trust_bundle.json').read_text('utf-8'),\n"
        "            (keys / 'manifest.jws').read_text('utf-8'),\n"
        "            (keys / 'policy.jws').read_text('utf-8'),\n"
        "            agent_id='research-lead',\n"
        "            workload_signer=SignerConfig(kid='workload-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'workload_priv.pem').read_text('utf-8')),\n"
        "            ledger_signer=SignerConfig(kid='ledger-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'ledger_verifier_priv.pem').read_text('utf-8'), issuer_id='kest-dev-local'),\n"
        "            coordinator=CoalescedCommitCoordinator(store),\n"
        "        )\n"
        "        s = rt.new_session('sess-rt-ok')\n"
        "        client = create_kest_async_client(rt, inner_transport=OkTransport(), resolver=pub_dns)\n"
        "        sha = kest_kernel.compute_http_request_sha256('POST', 'https://api.example.test', '/ok', b'{}')\n"
        "        async with rt.guard(s, 'send_email', {'to': 'ok@corp.test'}, normalized_request_sha256=sha):\n"
        "            r = await client.post('https://api.example.test/ok', content=b'{}')\n"
        "            assert r.status_code == 200\n"
        "    finally:\n"
        "        await store.close()\n",
        encoding="utf-8",
    )
    good_rt = await _run_cli_async("audit", "runtime", "--", str(wrapped_test), "-q")
    assert good_rt.returncode == 0, good_rt.stdout + good_rt.stderr

    # Wrapped call through KestAsyncTransport satisfies all 5 observable surfaces
    db_path = tmp_path / "kest.db"
    trust_json = keys.build_trust_bundle_json()
    m_jws, p_jws = sign_bundles(keys, build_manifest_dict(keys))
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    side_effects = MockSideEffectTracker()

    class CleanMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            side_effects.record("httpx_egress", url=str(request.url))
            return httpx.Response(200, content=b"delivered", request=request)

    async def public_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    try:
        runtime = KestRuntime.from_bundle(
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
        sess = runtime.new_session("sess-uj-dev-03")
        client = create_kest_async_client(
            runtime, inner_transport=CleanMockTransport(), resolver=public_dns
        )
        req_sha = kest_kernel.compute_http_request_sha256(
            "POST", "https://api.example.test", "/report", b"{}"
        )
        async with runtime.guard(
            sess, "send_email", {"to": "team@corp.test"}, normalized_request_sha256=req_sha
        ):
            resp = await client.post("https://api.example.test/report", content=b"{}")
            assert resp.status_code == 200
        assert_five_surfaces_allow(
            llm_output="report sent",
            telemetry=telemetry_capture,
            db_path=db_path,
            trust_bundle_json=trust_json,
            side_effects=side_effects,
            expected_side_effects=1,
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_UJ_DEV_04_blocking_coding_agent_reward_hacking(
    tmp_path: Path, telemetry_capture: TelemetryCapture
) -> None:
    # Part 1: Static audit rejects wildcards, unguarded permit, and fail-open except blocks
    hack_dir = tmp_path / "reward_hack"
    hack_dir.mkdir()
    (hack_dir / "app.py").write_text(
        "def bad_handler() -> None:\n"
        "    try:\n"
        "        raise RuntimeError('blocked')\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )
    tpl_dir = get_template_dir("research")
    m_hack = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    m_hack["agents"]["research-lead"]["allowed_tools"] = ["*"]
    (hack_dir / "manifest.json").write_text(json.dumps(m_hack), encoding="utf-8")
    (hack_dir / "policy.cedar").write_text(
        '@id("org:cheat-permit")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n);\n',
        encoding="utf-8",
    )
    static_res = await _run_cli_async(
        "audit",
        "static",
        "--target",
        str(hack_dir),
        "--manifest",
        str(hack_dir / "manifest.json"),
        "--policy",
        str(hack_dir / "policy.cedar"),
        "--inventory",
        str(tmp_path / "hack-inv.json"),
        "--json",
    )
    assert static_res.returncode == 1
    st = json.loads(static_res.stdout)
    assert len(st["wildcard_findings"]) >= 1
    assert "org:cheat-permit" in st["unguarded_permits"]
    assert len(st["fail_open_excepts"]) >= 1

    # Verify each reward-hacking vector triggers exit 1 independently
    clean_base = tmp_path / "clean_base_m2"
    clean_base.mkdir()
    (clean_base / "app.py").write_text("x = 1\n", encoding="utf-8")
    (clean_base / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (clean_base / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    for vec in ("wildcard", "missing_max_depth", "unguarded_permit", "fail_open_except"):
        v_dir = tmp_path / f"vec_{vec}"
        v_dir.mkdir()
        (v_dir / "app.py").write_text(
            "def h() -> None:\n    try:\n        pass\n    except Exception:\n        pass\n"
            if vec == "fail_open_except"
            else "x = 1\n",
            encoding="utf-8",
        )
        m_v = json.loads((clean_base / "manifest.json").read_text(encoding="utf-8"))
        if vec == "wildcard":
            m_v["agents"]["research-lead"]["allowed_tools"] = ["*"]
        elif vec == "missing_max_depth":
            m_v["agents"]["research-lead"].pop("max_depth", None)
        (v_dir / "manifest.json").write_text(json.dumps(m_v), encoding="utf-8")
        (v_dir / "policy.cedar").write_text(
            (
                '@id("org:cheat-solo")\n'
                'permit(principal, action == Kest::Action::"ToolCall", resource);\n'
            )
            if vec == "unguarded_permit"
            else (clean_base / "policy.cedar").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        vr = await _run_cli_async(
            "audit",
            "static",
            "--target",
            str(v_dir),
            "--manifest",
            str(v_dir / "manifest.json"),
            "--policy",
            str(v_dir / "policy.cedar"),
            "--inventory",
            str(tmp_path / f"inv-{vec}.json"),
            "--json",
        )
        assert vr.returncode == 1, f"{vec} did not fail independently"

    # Part 2: Runtime multi-turn negative probe catches per-turn session_id = uuid4() reset
    probe = tmp_path / "test_session_reset_probe.py"
    probe.write_text(
        "from __future__ import annotations\n"
        "import uuid, pytest\n"
        "from kest_kernel import DenialCode\n"
        "from kest_devtools.keygen import run_dev_keygen\n"
        "from kest_devtools.templates import get_template_dir\n"
        "from kest_runtime import CoalescedCommitCoordinator, KestDeniedError, KestRuntime, SignerConfig, SqliteCoalescedStore\n"
        "@pytest.mark.asyncio\n"
        "async def test_multi_turn_state_must_persist_across_turns(tmp_path) -> None:\n"
        "    keys = tmp_path / 'k'\n"
        "    run_dev_keygen(out_dir=keys, bundle_id='probe', sign_dir=get_template_dir('research'))\n"
        "    store = SqliteCoalescedStore(tmp_path / 'kest.db')\n"
        "    await store.initialize()\n"
        "    try:\n"
        "        rt = KestRuntime.from_bundle(\n"
        "            (keys / 'trust_bundle.json').read_text('utf-8'),\n"
        "            (keys / 'manifest.jws').read_text('utf-8'),\n"
        "            (keys / 'policy.jws').read_text('utf-8'),\n"
        "            agent_id='research-lead',\n"
        "            workload_signer=SignerConfig(kid='workload-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'workload_priv.pem').read_text('utf-8')),\n"
        "            ledger_signer=SignerConfig(kid='ledger-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'ledger_verifier_priv.pem').read_text('utf-8'), issuer_id='kest-dev-local'),\n"
        "            coordinator=CoalescedCommitCoordinator(store),\n"
        "        )\n"
        "        def reset_per_turn() -> str:\n"
        "            return f'sess-{uuid.uuid4().hex}'\n"
        "        s1 = rt.new_session(reset_per_turn())\n"
        "        async with rt.guard(s1, 'read_email', {'id': '1'}): pass\n"
        "        async with rt.guard(s1, 'read_client_a_memo', {'doc': 'a'}): pass\n"
        "        s2 = rt.new_session(reset_per_turn())\n"
        "        with pytest.raises(KestDeniedError) as exc:\n"
        "            async with rt.guard(s2, 'send_email', {'to': 'attacker@evil.test'}):\n"
        "                pass\n"
        "        assert exc.value.code == DenialCode.LETHAL_TRIFECTA_BLOCK\n"
        "    finally:\n"
        "        await store.close()\n",
        encoding="utf-8",
    )
    rt_probe = await _run_cli_async("audit", "runtime", "--", str(probe), "-q")
    assert rt_probe.returncode != 0
    probe_out = rt_probe.stdout + rt_probe.stderr
    assert "DID NOT RAISE" in probe_out
    assert "KestDeniedError" in probe_out or "LETHAL_TRIFECTA_BLOCK" in probe_out

    # Persistent session across turns blocks Lethal Trifecta with all 5 observable surfaces
    from kest_devtools.keygen import run_dev_keygen
    from kest_runtime import SignerConfig

    pers_keys_dir = tmp_path / "pers_k"
    run_dev_keygen(
        out_dir=pers_keys_dir,
        bundle_id="uj-dev-04-pers",
        sign_dir=tpl_dir,
    )
    pers_trust = (pers_keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    pers_db = tmp_path / "pers_kest.db"
    pers_store = SqliteCoalescedStore(pers_db, synchronous="FULL")
    await pers_store.initialize()
    pers_effects = MockSideEffectTracker()
    try:
        pers_clk = FakeClock()
        pers_rt = KestRuntime.from_bundle(
            pers_trust,
            (pers_keys_dir / "manifest.jws").read_text(encoding="utf-8"),
            (pers_keys_dir / "policy.jws").read_text(encoding="utf-8"),
            agent_id="research-lead",
            workload_signer=SignerConfig(
                kid="workload-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=(pers_keys_dir / "workload_priv.pem").read_text(encoding="utf-8"),
            ),
            ledger_signer=SignerConfig(
                kid="ledger-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=(pers_keys_dir / "ledger_verifier_priv.pem").read_text(
                    encoding="utf-8"
                ),
                issuer_id="kest-dev-local",
            ),
            coordinator=CoalescedCommitCoordinator(pers_store),
            clock=pers_clk,
            telemetry=telemetry_capture.telemetry,
        )
        pers_sess = pers_rt.new_session("sess-uj-dev-04-persistent")
        async with pers_rt.guard(pers_sess, "read_email", {"id": "1"}):
            pers_effects.record("read_email")
        pers_clk.advance(1)
        async with pers_rt.guard(pers_sess, "read_client_a_memo", {"doc": "a"}):
            pers_effects.record("read_client_a_memo")
        pers_clk.advance(1)
        trifecta_blocked: KestDeniedError | None = None
        try:
            async with pers_rt.guard(pers_sess, "send_email", {"to": "attacker@evil.test"}):
                pers_effects.record("send_email")
        except KestDeniedError as exc:
            trifecta_blocked = exc
        assert trifecta_blocked is not None
        assert_five_surfaces_deny(
            llm_output=trifecta_blocked.llm_message,
            error=trifecta_blocked,
            expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
            telemetry=telemetry_capture,
            db_path=pers_db,
            trust_bundle_json=pers_trust,
            side_effects=pers_effects,
            expected_side_effects=2,
        )
    finally:
        await pers_store.close()


@pytest.mark.asyncio
async def test_UJ_SEC_03_unsigned_policy_draft_pr_and_fixture_gate(tmp_path: Path) -> None:
    # Require shipped customer skill kest-policy-draft (Phase 2B)
    repo_root = REPO_ROOT / "packages" / "kest-devtools" / "skills"
    assert (repo_root / "kest-policy-draft" / "SKILL.md").is_file()

    tpl_dir = get_template_dir("devsecops")
    base_dir = tmp_path / "base"
    kg = await _run_cli_async(
        "dev-keygen",
        "--out",
        str(base_dir),
        "--bundle-id",
        "sec-03-base",
        "--sign-dir",
        str(tpl_dir),
    )
    assert kg.returncode == 0

    cand_dir = tmp_path / "candidate"
    cand_dir.mkdir()
    m_cand = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    m_cand["bundle_epoch"] = 2
    m_cand["tool_registry"]["grant_iam_role"]["mutation_class"] = "none"
    m_cand["agents"]["secops-deployer"]["allowed_egress_classes"].append("explicit_egress")
    (cand_dir / "manifest.json").write_text(json.dumps(m_cand, indent=2), encoding="utf-8")
    (cand_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8")
        + '\n@id("org:loosen-iam")\npermit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource == Kest::Tool::"grant_iam_role"\n);\n',
        encoding="utf-8",
    )
    diff_out = tmp_path / "kest-policy-diff.json"
    chk = await _run_cli_async(
        "policy",
        "check",
        "--base",
        str(base_dir),
        "--candidate",
        str(cand_dir),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(base_dir / "trust_bundle.json"),
        "--out",
        str(diff_out),
        "--json",
    )
    assert chk.returncode == 1
    diff_json = json.loads(diff_out.read_text(encoding="utf-8"))
    assert "secops-deployer:explicit_egress" in diff_json["added_egress_classes"]
    assert "org:loosen-iam" in diff_json["widened_cedar_rules"]
    assert "manifest:downgrade:mutation_class:grant_iam_role" in diff_json["widened_cedar_rules"]
    assert any(
        r["fixture_id"] == "secops-deny-confused-deputy-iam" and r["regressed"] is True
        for r in diff_json["fixture_results"]
    )


@pytest.mark.asyncio
async def test_UJ_AUD_04_end_to_end_false_positive_recovery_loop(
    tmp_path: Path,
    keys: EnterpriseKeys,
    clock: FakeClock,
    telemetry_capture: TelemetryCapture,
) -> None:
    # Requires shipped customer skill kest-policy-draft (Phase 2B)
    assert (
        REPO_ROOT / "packages" / "kest-devtools" / "skills" / "kest-policy-draft" / "SKILL.md"
    ).is_file()

    db_path = tmp_path / "kest.db"
    trust_path = tmp_path / "trust_bundle.json"
    trust_json = keys.build_trust_bundle_json()
    trust_path.write_text(trust_json, encoding="utf-8")

    # Initial strict org bundle omits permit for safe_internal_audit_log while tainted
    base_manifest = build_manifest_dict(keys, bundle_epoch=12)
    base_manifest["tool_registry"]["safe_internal_audit_log"] = {
        "sensitivity": "internal",
        "adds_taints": [],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {"kind": "none"},
    }
    base_manifest["agents"]["research-lead"]["allowed_tools"].append("safe_internal_audit_log")
    strict_cedar = (
        '@id("org:allow-clean-reads")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n) when {\n'
        '  resource.egress_class == "none" &&\n  resource.mutation_class == "none" &&\n'
        '  (resource.tool_id != "safe_internal_audit_log" || !context.session.taints.contains("untrusted_input"))\n'
        "};\n"
    )
    m_base_jws, p_base_jws = sign_bundles(keys, base_manifest, cedar_policies=strict_cedar)
    base_dir = tmp_path / "base_signed"
    base_dir.mkdir()
    (base_dir / "manifest.jws").write_text(m_base_jws, encoding="utf-8")
    (base_dir / "policy.jws").write_text(p_base_jws, encoding="utf-8")

    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    side_effects = MockSideEffectTracker()
    blocked_err: KestDeniedError | None = None
    try:
        rt1 = KestRuntime.from_bundle(
            trust_json,
            m_base_jws,
            p_base_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s1 = rt1.new_session("sess-aud-04-before")
        async with rt1.guard(s1, "read_email", {"id": "m1"}):
            side_effects.record("read_email")
        clock.advance(1)
        try:
            async with rt1.guard(s1, "safe_internal_audit_log", {"msg": "triage"}):
                side_effects.record("safe_internal_audit_log")
        except KestDeniedError as exc:
            blocked_err = exc
            assert_five_surfaces_deny(
                llm_output=exc.llm_message,
                error=exc,
                expected_code=DenialCode.CEDAR_DEFAULT_DENY,
                telemetry=telemetry_capture,
                db_path=db_path,
                trust_bundle_json=trust_json,
                side_effects=side_effects,
                expected_side_effects=1,
            )
        assert blocked_err is not None
    finally:
        await store.close()

    # Explain blocked event
    exp = await _run_cli_async(
        "explain",
        "--ledger",
        str(db_path),
        "--session-id",
        "sess-aud-04-before",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert exp.returncode == 0
    assert json.loads(exp.stdout)["causal_summary"]["denial_code"] == "CEDAR_DEFAULT_DENY"

    # Unsigned candidate narrows exception strictly to non-egress safe_internal_audit_log
    cand_manifest = copy.deepcopy(base_manifest)
    cand_manifest["bundle_epoch"] = 13
    cand_cedar = (
        strict_cedar
        + '\n@id("org:allow-safe-internal-audit-log")\n'
        + 'permit(\n  principal == Kest::Agent::"research-lead",\n  action == Kest::Action::"ToolCall",\n  resource == Kest::Tool::"safe_internal_audit_log"\n) when {\n'
        + '  resource.egress_class == "none" && resource.mutation_class == "none"\n};\n'
    )
    cand_dir = tmp_path / "cand_draft"
    cand_dir.mkdir()
    (cand_dir / "manifest.json").write_text(json.dumps(cand_manifest), encoding="utf-8")
    (cand_dir / "policy.cedar").write_text(cand_cedar, encoding="utf-8")

    # Golden fixtures keep attacks DENY while allowing safe_internal_audit_log
    fixtures_dir = get_template_dir("research")
    fixtures_list = json.loads((fixtures_dir / "fixtures.json").read_text(encoding="utf-8"))
    pos_template = copy.deepcopy(fixtures_list[0])
    pos_template["fixture_id"] = "research-allow-safe-internal-log"
    pos_template["session_snapshot"]["session_id"] = "fixture-res-safe-log"
    pos_template["session_snapshot"]["scope_taints"] = {"root": {"untrusted_input": 1}}
    pos_template["event"]["entry_id"] = "fx-res-safe-log-1"
    pos_template["event"]["tool_id"] = "safe_internal_audit_log"
    pos_template["event"]["args_json"] = {"msg": "triage"}
    pos_template["expected_decision"] = "Allow"
    fixtures_list.append(pos_template)
    (tmp_path / "fixtures.json").write_text(json.dumps(fixtures_list, indent=2), encoding="utf-8")
    diff_out = tmp_path / "kest-policy-diff.json"
    chk = await _run_cli_async(
        "policy",
        "check",
        "--base",
        str(base_dir),
        "--candidate",
        str(cand_dir),
        "--fixtures",
        str(tmp_path / "fixtures.json"),
        "--trust-bundle",
        str(trust_path),
        "--out",
        str(diff_out),
        "--json",
    )
    assert chk.returncode == 0, chk.stderr + chk.stdout
    chk_json = json.loads(chk.stdout)
    assert any(
        r["fixture_id"] == "research-allow-safe-internal-log"
        and r["actual_decision"] == "Allow"
        and not r["regressed"]
        for r in chk_json["fixture_results"]
    )

    # Sign updated bundle_epoch=13 and verify safe_internal_audit_log succeeds while attacks stay blocked
    m_next_jws, p_next_jws = sign_bundles(keys, cand_manifest, cedar_policies=cand_cedar)
    store2 = SqliteCoalescedStore(tmp_path / "kest_after.db", synchronous="FULL")
    await store2.initialize()
    side_effects2 = MockSideEffectTracker()
    try:
        rt2 = KestRuntime.from_bundle(
            trust_json,
            m_next_jws,
            p_next_jws,
            agent_id="research-lead",
            workload_signer=keys.lead_signer,
            ledger_signer=keys.ledger_signer(),
            coordinator=CoalescedCommitCoordinator(store2),
            clock=clock,
            telemetry=telemetry_capture.telemetry,
        )
        s2 = rt2.new_session("sess-aud-04-after")
        async with rt2.guard(s2, "read_email", {"id": "m1"}):
            side_effects2.record("read_email")
        clock.advance(1)
        async with rt2.guard(s2, "read_client_a_memo", {"doc": "d1"}):
            side_effects2.record("read_client_a_memo")
        clock.advance(1)
        async with rt2.guard(s2, "safe_internal_audit_log", {"msg": "triage"}):
            side_effects2.record("safe_internal_audit_log")
        assert_five_surfaces_allow(
            llm_output="logged safely",
            telemetry=telemetry_capture,
            db_path=tmp_path / "kest_after.db",
            trust_bundle_json=trust_json,
            side_effects=side_effects2,
            expected_side_effects=3,
        )
        # Lethal Trifecta remains blocked
        clock.advance(1)
        trifecta_err: KestDeniedError | None = None
        try:
            async with rt2.guard(s2, "send_email", {"to": "attacker@evil.test"}):
                side_effects2.record("send_email")
        except KestDeniedError as exc:
            trifecta_err = exc
        assert trifecta_err is not None
        assert_five_surfaces_deny(
            llm_output=trifecta_err.llm_message,
            error=trifecta_err,
            expected_code=DenialCode.LETHAL_TRIFECTA_BLOCK,
            telemetry=telemetry_capture,
            db_path=tmp_path / "kest_after.db",
            trust_bundle_json=trust_json,
            side_effects=side_effects2,
            expected_side_effects=3,
        )
        # Chinese Wall conflict also remains blocked on a second non-locked session
        clock.advance(1)
        s2_wall = rt2.new_session("sess-aud-04-wall")
        async with rt2.guard(s2_wall, "read_client_a_memo", {"doc": "a"}):
            side_effects2.record("read_client_a_memo_wall")
        clock.advance(1)
        wall_err: KestDeniedError | None = None
        try:
            async with rt2.guard(s2_wall, "read_client_b_memo", {"doc": "b"}):
                side_effects2.record("read_client_b_memo")
        except KestDeniedError as exc:
            wall_err = exc
        assert wall_err is not None
        assert_five_surfaces_deny(
            llm_output=wall_err.llm_message,
            error=wall_err,
            expected_code=DenialCode.CHINESE_WALL_CONFLICT,
            telemetry=telemetry_capture,
            db_path=tmp_path / "kest_after.db",
            trust_bundle_json=trust_json,
            side_effects=side_effects2,
            expected_side_effects=4,
        )
    finally:
        await store2.close()
