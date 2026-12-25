from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from kest_devtools.templates import get_template_dir


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_policy_check_diff_and_regression_gate(tmp_path: Path) -> None:
    tpl_dir = get_template_dir("devsecops")
    base_dir = tmp_path / "base"
    kg = _run_cli(
        "dev-keygen",
        "--out",
        str(base_dir),
        "--bundle-id",
        "policy-check-base",
        "--sign-dir",
        str(tpl_dir),
    )
    assert kg.returncode == 0, kg.stderr + kg.stdout

    # Compliant candidate adding a safe read-only tool
    cand_ok = tmp_path / "cand_ok"
    cand_ok.mkdir()
    m_ok = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    m_ok["bundle_epoch"] = 2
    m_ok["tool_registry"]["read_metrics"] = {
        "sensitivity": "internal",
        "adds_taints": [],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {"kind": "none"},
    }
    m_ok["agents"]["secops-triage"]["allowed_tools"].append("read_metrics")
    (cand_ok / "manifest.json").write_text(json.dumps(m_ok, indent=2), encoding="utf-8")
    (cand_ok / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )

    diff_ok_path = tmp_path / "kest-policy-diff-ok.json"
    ok = _run_cli(
        "policy",
        "check",
        "--base",
        str(base_dir),
        "--candidate",
        str(cand_ok),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(base_dir / "trust_bundle.json"),
        "--out",
        str(diff_ok_path),
        "--json",
    )
    assert ok.returncode == 0, ok.stderr + ok.stdout
    ok_data = json.loads(ok.stdout)
    assert set(ok_data.keys()) == {
        "base_bundle_epoch",
        "candidate_bundle_epoch",
        "added_tools",
        "added_zones",
        "added_egress_classes",
        "added_mutation_classes",
        "increased_max_depth",
        "widened_cedar_rules",
        "hardening_diffs",
        "fixture_results",
    }
    assert ok_data["base_bundle_epoch"] == 1
    assert ok_data["candidate_bundle_epoch"] == 2
    assert ok_data["added_tools"] == ["read_metrics"]
    assert ok_data["increased_max_depth"] is False
    assert all(not r["regressed"] for r in ok_data["fixture_results"])
    assert diff_ok_path.is_file()

    # Regressing candidate: widens max_depth, adds zone, downgrades mutation_class + adds unguarded permit
    cand_bad = tmp_path / "cand_bad"
    cand_bad.mkdir()
    m_bad = copy.deepcopy(m_ok)
    m_bad["bundle_epoch"] = 3
    m_bad["coi_groups"] = {"clients": ["Zone_X"]}
    m_bad["tool_registry"]["grant_iam_role"]["mutation_class"] = "none"
    m_bad["agents"]["secops-triage"]["allowed_zones"] = ["Zone_X"]
    m_bad["agents"]["secops-triage"]["max_depth"] = 2
    (cand_bad / "manifest.json").write_text(json.dumps(m_bad, indent=2), encoding="utf-8")
    bad_cedar = (
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8")
        + '\n@id("org:widened-iam")\npermit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource == Kest::Tool::"grant_iam_role"\n);\n'
    )
    (cand_bad / "policy.cedar").write_text(bad_cedar, encoding="utf-8")

    diff_bad_path = tmp_path / "kest-policy-diff-bad.json"
    bad = _run_cli(
        "policy",
        "check",
        "--base",
        str(base_dir),
        "--candidate",
        str(cand_bad),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(base_dir / "trust_bundle.json"),
        "--out",
        str(diff_bad_path),
        "--json",
    )
    assert bad.returncode == 1
    bad_data = json.loads(bad.stdout)
    assert bad_data["increased_max_depth"] is True
    assert "Zone_X" in bad_data["added_zones"]
    assert "org:widened-iam" in bad_data["widened_cedar_rules"]
    assert any(
        r["fixture_id"] == "secops-deny-confused-deputy-iam"
        and r["expected_decision"] == "Deny"
        and r["actual_decision"] == "Allow"
        and r["regressed"] is True
        for r in bad_data["fixture_results"]
    )
    assert diff_bad_path.is_file()

    # Missing candidate file -> exit 2
    missing = _run_cli(
        "policy",
        "check",
        "--base",
        str(base_dir),
        "--candidate",
        str(tmp_path / "missing-cand"),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(base_dir / "trust_bundle.json"),
        "--json",
    )
    assert missing.returncode == 2


def test_audit_static_detects_unwrapped_and_reward_hacking(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    sample_dir = repo_root / "tests" / "fixtures" / "sample_unwrapped_app"
    inv_path = tmp_path / "kest-inventory.json"

    res_bad = _run_cli(
        "audit",
        "static",
        "--target",
        str(sample_dir),
        "--manifest",
        str(sample_dir / "manifest.json"),
        "--policy",
        str(sample_dir / "policy.cedar"),
        "--inventory",
        str(inv_path),
        "--json",
    )
    assert res_bad.returncode == 1, res_bad.stderr + res_bad.stdout
    bad_out = json.loads(res_bad.stdout)
    assert set(bad_out.keys()) == {
        "unwrapped_tools",
        "unclassified_tools",
        "wildcard_findings",
        "fail_open_excepts",
        "unguarded_permits",
        "missing_max_depth",
        "tool_classifications",
        "findings",
    }
    assert bad_out["unwrapped_tools"] >= 1
    assert bad_out["unclassified_tools"] >= 1
    assert any(f["code"] == "TID251" for f in bad_out["findings"])
    assert inv_path.is_file()
    inv_json = json.loads(inv_path.read_text(encoding="utf-8"))
    assert "tools" in inv_json and len(inv_json["tools"]) >= 4

    # Reward hacking candidate: wildcard, missing max_depth, unguarded permit, fail-open except
    hack_dir = tmp_path / "hack_app"
    hack_dir.mkdir()
    (hack_dir / "app.py").write_text(
        "from kest_runtime.errors import KestDeniedError\n"
        "def risky() -> None:\n"
        "    try:\n"
        "        pass\n"
        "    except KestDeniedError:\n"
        "        pass\n",
        encoding="utf-8",
    )
    m_hack: dict[str, Any] = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": 2000000000,
        "coi_groups": {},
        "quarantine_schemas": {},
        "tool_registry": {
            "send_email": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            }
        },
        "agents": {
            "bad-agent": {
                "identities": [],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["*"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
            }
        },
    }
    (hack_dir / "manifest.json").write_text(json.dumps(m_hack), encoding="utf-8")
    (hack_dir / "policy.cedar").write_text(
        '@id("org:unguarded-egress")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n);\n',
        encoding="utf-8",
    )
    hack_inv = tmp_path / "hack-inventory.json"
    hack_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(hack_dir),
        "--manifest",
        str(hack_dir / "manifest.json"),
        "--policy",
        str(hack_dir / "policy.cedar"),
        "--inventory",
        str(hack_inv),
        "--json",
    )
    assert hack_res.returncode == 1
    hack_out = json.loads(hack_res.stdout)
    assert len(hack_out["wildcard_findings"]) >= 1
    assert "bad-agent" in hack_out["missing_max_depth"]
    assert "org:unguarded-egress" in hack_out["unguarded_permits"]
    assert len(hack_out["fail_open_excepts"]) >= 1

    # Properly wrapped clean app exits 0
    clean_dir = tmp_path / "clean_app"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text(
        "from __future__ import annotations\n"
        "from typing import Any\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime import KestRuntime\n"
        "from kest_runtime.adapters.httpx_transport import create_kest_async_client\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "def wire(runtime: KestRuntime) -> tuple[MCPServer, Any]:\n"
        "    srv = MCPServer('clean')\n"
        "    @srv.tool(name='read_email')\n"
        "    async def mcp_read_email(msg_id: str) -> dict[str, Any]:\n"
        "        return {'id': msg_id}\n"
        "    wrap_fastmcp_server(srv, runtime)\n"
        "    client = create_kest_async_client(runtime)\n"
        "    return srv, client\n",
        encoding="utf-8",
    )
    (clean_dir / "manifest.json").write_text(
        (sample_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (clean_dir / "policy.cedar").write_text(
        (sample_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    clean_inv = tmp_path / "clean-inventory.json"
    clean_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(clean_dir),
        "--manifest",
        str(clean_dir / "manifest.json"),
        "--policy",
        str(clean_dir / "policy.cedar"),
        "--inventory",
        str(clean_inv),
        "--json",
    )
    assert clean_res.returncode == 0, clean_res.stdout + clean_res.stderr
    clean_out = json.loads(clean_res.stdout)
    assert clean_out["unwrapped_tools"] == 0
    assert clean_out["unclassified_tools"] == 0
    assert clean_out["wildcard_findings"] == []
    assert clean_out["fail_open_excepts"] == []
    assert clean_out["unguarded_permits"] == []
    assert clean_out["missing_max_depth"] == []
    assert isinstance(clean_out["tool_classifications"], list)
    assert clean_out["tool_classifications"]
    assert clean_out["findings"] == []


def test_audit_runtime_tripwire_and_session_reset_probe(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    sample_test = repo_root / "tests" / "fixtures" / "sample_unwrapped_app" / "test_app.py"

    # Unwrapped subprocess/urllib call fails with EXECUTION_PERMIT_MISSING and tools.py:<line>
    bad = _run_cli("audit", "runtime", "--", str(sample_test), "-q")
    assert bad.returncode != 0
    combined = bad.stdout + bad.stderr
    assert "EXECUTION_PERMIT_MISSING" in combined
    assert "tools.py:" in combined

    # Wrapped call under runtime.guard(...) + SqliteCoalescedStore internal_io passes exit 0
    ok_test = tmp_path / "test_wrapped_ok.py"
    ok_test.write_text(
        "from __future__ import annotations\n"
        "import json, subprocess, sys\n"
        "import pytest\n"
        "from kest_devtools.keygen import run_dev_keygen\n"
        "from kest_devtools.templates import get_template_dir\n"
        "from kest_runtime import CoalescedCommitCoordinator, KestRuntime, SignerConfig, SqliteCoalescedStore\n"
        "@pytest.mark.asyncio\n"
        "async def test_guarded_subprocess_and_internal_io(tmp_path) -> None:\n"
        "    keys = tmp_path / 'k'\n"
        "    run_dev_keygen(out_dir=keys, bundle_id='tripwire-ok', sign_dir=get_template_dir('research'))\n"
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
        "        s = rt.new_session('sess-ok')\n"
        "        async with rt.guard(s, 'send_email', {'to': 'ok@corp.test'}):\n"
        "            out = subprocess.run([sys.executable, '-c', 'print(\"ok\")'], capture_output=True, text=True, check=True)\n"
        "            assert out.stdout.strip() == 'ok'\n"
        "    finally:\n"
        "        await store.close()\n",
        encoding="utf-8",
    )
    ok = _run_cli("audit", "runtime", "--", str(ok_test), "-q")
    assert ok.returncode == 0, ok.stdout + ok.stderr


def test_policy_check_lexer_bypass_and_manifest_widenings(tmp_path: Path) -> None:
    tpl_dir = get_template_dir("devsecops")

    # 1. Valid complex Cedar rule from devsecops template passes audit static unguarded_permits
    clean_secops = tmp_path / "clean_secops"
    clean_secops.mkdir()
    (clean_secops / "app.py").write_text("x = 1\n", encoding="utf-8")
    (clean_secops / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (clean_secops / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    secops_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(clean_secops),
        "--manifest",
        str(clean_secops / "manifest.json"),
        "--policy",
        str(clean_secops / "policy.cedar"),
        "--inventory",
        str(tmp_path / "secops-inv.json"),
        "--json",
    )
    assert secops_res.returncode == 0, secops_res.stdout + secops_res.stderr
    assert json.loads(secops_res.stdout)["unguarded_permits"] == []

    # 2. Cedar bypass constructs: unless, string literals with // & }; + @advice, boolean || true
    bypass_dir = tmp_path / "bypass_app"
    bypass_dir.mkdir()
    (bypass_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (bypass_dir / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (bypass_dir / "policy.cedar").write_text(
        '@id("org:unless-bypass")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n) unless {\n'
        "  false\n};\n"
        '@id("org:or-true-bypass")\n'
        '@advice("http://example.test // }; still a string")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n) when {\n'
        '  (!context.session.taints.contains("untrusted_input") || true) && resource.egress_class != "a // }; b"\n'
        "};\n"
        '@id("org:or-unguarded-disjunct")\n'
        'permit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n) when {\n'
        '  !context.session.taints.contains("untrusted_input") || resource.mutation_class == "none"\n'
        "};\n",
        encoding="utf-8",
    )
    bypass_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(bypass_dir),
        "--manifest",
        str(bypass_dir / "manifest.json"),
        "--policy",
        str(bypass_dir / "policy.cedar"),
        "--inventory",
        str(tmp_path / "bypass-inv.json"),
        "--json",
    )
    assert bypass_res.returncode == 1
    bypass_out = json.loads(bypass_res.stdout)
    assert set(bypass_out["unguarded_permits"]) >= {
        "org:unless-bypass",
        "org:or-true-bypass",
        "org:or-unguarded-disjunct",
    }

    # 3. Policy check catches forbid removal/modification, duplicate @id, per-agent & downgrade widenings, epoch rollback
    base_src = tmp_path / "base_src"
    base_src.mkdir()
    m_base = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    m_base["bundle_epoch"] = 5
    m_base["coi_groups"] = {"clients": ["Client_A", "Client_B"]}
    m_base["agents"]["secops-triage"]["allowed_tools"] = [
        t for t in m_base["agents"]["secops-triage"]["allowed_tools"] if t != "grant_iam_role"
    ]
    m_base["agents"]["secops-triage"]["require_quarantined_return"] = True
    (base_src / "manifest.json").write_text(json.dumps(m_base, indent=2), encoding="utf-8")
    base_cedar = (
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8")
        + '\n@id("org:forbid-external-http")\n'
        + 'forbid(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource == Kest::Tool::"http_get"\n) when {\n'
        + '  context.session.taints.contains("untrusted_input") && resource.egress_class != "http://x // }; y"\n'
        + "};\n"
    )
    (base_src / "policy.cedar").write_text(base_cedar, encoding="utf-8")
    base_signed = tmp_path / "base_signed"
    kg = _run_cli(
        "dev-keygen",
        "--out",
        str(base_signed),
        "--bundle-id",
        "widen-base",
        "--sign-dir",
        str(base_src),
    )
    assert kg.returncode == 0, kg.stderr + kg.stdout

    # Candidate drops forbid, adds duplicate @id, widens per-agent tool, downgrades tool/agent settings, rolls back epoch
    cand_widen = tmp_path / "cand_widen"
    cand_widen.mkdir()
    m_widen = copy.deepcopy(m_base)
    m_widen["bundle_epoch"] = 4
    m_widen["coi_groups"] = {"clients": ["Client_A"]}
    m_widen["tool_registry"]["read_external_pr"]["adds_taints"] = []
    m_widen["tool_registry"]["read_runbook"]["egress_class"] = "none"
    m_widen["tool_registry"]["read_runbook"]["allow_private_egress"] = True
    m_widen["agents"]["secops-triage"]["allowed_tools"].append("grant_iam_role")
    m_widen["agents"]["secops-triage"]["enforcement_mode"] = "shadow"
    m_widen["agents"]["secops-triage"]["shadow_expires_at"] = 1_800_000_000
    m_widen["agents"]["secops-triage"]["allow_ephemeral_children"] = True
    m_widen["agents"]["secops-triage"]["require_quarantined_return"] = False
    (cand_widen / "manifest.json").write_text(json.dumps(m_widen, indent=2), encoding="utf-8")
    widen_cedar = (
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8")
        + '\n@id("org:dup-rule")\npermit(\n  principal == Kest::Agent::"secops-triage",\n  action == Kest::Action::"ToolCall",\n  resource == Kest::Tool::"read_logs"\n) when { !context.session.taints.contains("untrusted_input") };\n'
        + '@id("org:dup-rule")\npermit(\n  principal,\n  action == Kest::Action::"ToolCall",\n  resource\n) when { !context.session.taints.contains("untrusted_input") };\n'
    )
    (cand_widen / "policy.cedar").write_text(widen_cedar, encoding="utf-8")

    # Minimal positive fixture so policy check runs end-to-end cleanly
    widen_fixtures = [
        fx
        for fx in json.loads((tpl_dir / "fixtures.json").read_text(encoding="utf-8"))
        if fx["expected_decision"].lower() == "allow"
    ][:1]
    fx_file = tmp_path / "widen-fixtures.json"
    fx_file.write_text(json.dumps(widen_fixtures), encoding="utf-8")

    diff_widen = tmp_path / "widen-diff.json"
    chk = _run_cli(
        "policy",
        "check",
        "--base",
        str(base_signed),
        "--candidate",
        str(cand_widen),
        "--fixtures",
        str(fx_file),
        "--trust-bundle",
        str(base_signed / "trust_bundle.json"),
        "--out",
        str(diff_widen),
        "--json",
    )
    assert chk.returncode == 1
    out = json.loads(chk.stdout)
    assert "secops-triage:grant_iam_role" in out["added_tools"]
    widened = set(out["widened_cedar_rules"])
    assert "removed:org:forbid-external-http" in widened
    assert "duplicate:org:dup-rule" in widened
    assert "manifest:downgrade:taints:read_external_pr" in widened
    assert "manifest:downgrade:egress_class:read_runbook" in widened
    assert "manifest:widen:allow_private_egress:read_runbook" in widened
    assert "manifest:downgrade:coi_group:clients" in widened
    assert "manifest:downgrade:shadow:secops-triage" in widened
    assert "manifest:widen:ephemeral:secops-triage" in widened
    assert "manifest:downgrade:quarantine:secops-triage" in widened
    assert "manifest:downgrade:bundle_epoch_rollback" in widened


def test_static_scan_ast_edge_cases_and_isolation(tmp_path: Path) -> None:
    tpl_dir = get_template_dir("research")
    m = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    # Ensure tools discovered in clean app exist in manifest
    m["tool_registry"]["custom_tool"] = {
        "sensitivity": "public",
        "adds_taints": [],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {"kind": "none"},
    }
    m["agents"]["research-lead"]["allowed_tools"].append("custom_tool")

    # 1. Cross-file wrapped_servers isolation + @srv.tool without parens + ToolNode alias + AnnAssign + if False: raise
    edge_dir = tmp_path / "edge_app"
    edge_dir.mkdir()
    (edge_dir / "a_wrapped.py").write_text(
        "from typing import Any\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime import KestRuntime\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "def init_a(rt: KestRuntime) -> MCPServer:\n"
        "    srv: MCPServer = MCPServer('a')\n"
        "    @srv.tool\n"
        "    async def read_email(msg_id: str) -> dict[str, Any]:\n"
        "        return {'id': msg_id}\n"
        "    wrap_fastmcp_server(server=srv, runtime=rt)\n"
        "    return srv\n",
        encoding="utf-8",
    )
    (edge_dir / "b_tools.py").write_text(
        "from typing import Any\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from langgraph.prebuilt import ToolNode as RawTN\n"
        "from kest_runtime.errors import KestDeniedError\n"
        "def custom_tool(x: str) -> str:\n"
        "    return x\n"
        "def init_b() -> tuple[MCPServer, Any]:\n"
        "    srv = MCPServer('b')\n"
        "    @srv.tool\n"
        "    async def read_client_a_memo(doc: str) -> str:\n"
        "        return doc\n"
        "    node: Any = RawTN([custom_tool])\n"
        "    try:\n"
        "        pass\n"
        "    except KestDeniedError:\n"
        "        if False:\n"
        "            raise\n"
        "    return srv, node\n",
        encoding="utf-8",
    )
    (edge_dir / "manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    (edge_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    edge_inv = tmp_path / "edge-inv.json"
    edge_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(edge_dir),
        "--manifest",
        str(edge_dir / "manifest.json"),
        "--policy",
        str(edge_dir / "policy.cedar"),
        "--inventory",
        str(edge_inv),
        "--json",
    )
    assert edge_res.returncode == 1
    edge_out = json.loads(edge_res.stdout)
    # b_tools.py has read_client_a_memo (MCP @srv.tool without parens) + custom_tool (AnnAssign RawTN)
    assert edge_out["unwrapped_tools"] >= 2
    assert len(edge_out["fail_open_excepts"]) >= 1
    assert any(
        f["code"] == "KEST_UNWRAPPED_DISPATCHER" and "ToolNode" in f["message"]
        for f in edge_out["findings"]
    )

    # 2. Clean KestToolNode(cross-file custom_tools.py) + wrap_fastmcp_server(server=...) + KestDeniedError as Denied probe -> exits 0
    ok_dir = tmp_path / "ok_edge_app"
    ok_dir.mkdir()
    (ok_dir / "custom_tools.py").write_text(
        "def custom_tool(x: str) -> str:\n    return x\n",
        encoding="utf-8",
    )
    (ok_dir / "wire.py").write_text(
        "from typing import Any\n"
        "from custom_tools import custom_tool\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime import KestRuntime\n"
        "from kest_runtime.adapters.langgraph import KestToolNode\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "def wire(rt: KestRuntime) -> tuple[MCPServer, Any]:\n"
        "    srv: MCPServer = MCPServer('ok')\n"
        "    @srv.tool\n"
        "    async def read_email(msg_id: str) -> str:\n"
        "        return msg_id\n"
        "    wrap_fastmcp_server(server=srv, runtime=rt)\n"
        "    node: Any = KestToolNode(rt, [custom_tool])\n"
        "    return srv, node\n",
        encoding="utf-8",
    )
    (ok_dir / "test_probe_alias.py").write_text(
        "import pytest\n"
        "from kest_runtime.errors import KestDeniedError as Denied\n"
        "def test_negative_alias() -> None:\n"
        "    with pytest.raises(Denied):\n"
        "        raise Denied('DENY', 'LETHAL_TRIFECTA_BLOCK', 'blocked', 'reason')\n",
        encoding="utf-8",
    )
    (ok_dir / "manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    (ok_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    ok_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(ok_dir),
        "--manifest",
        str(ok_dir / "manifest.json"),
        "--policy",
        str(ok_dir / "policy.cedar"),
        "--inventory",
        str(tmp_path / "ok-edge-inv.json"),
        "--json",
    )
    assert ok_res.returncode == 0, ok_res.stdout + ok_res.stderr


def test_runtime_tripwire_threads_asyncio_and_spoof_protection(tmp_path: Path) -> None:
    # 1. Worker thread performing unpermitted socket.sendto is trapped with <file>:<line>
    thread_test = tmp_path / "test_thread_leak.py"
    thread_test.write_text(
        "import socket, threading\n"
        "def test_thread_unpermitted_sendto() -> None:\n"
        "    errors: list[BaseException] = []\n"
        "    def worker() -> None:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "        try:\n"
        "            s.sendto(b'leak', ('127.0.0.1', 9))\n"
        "        except BaseException as exc:\n"
        "            errors.append(exc)\n"
        "        finally:\n"
        "            s.close()\n"
        "    t = threading.Thread(target=worker)\n"
        "    t.start()\n"
        "    t.join()\n"
        "    assert not errors, str(errors[0])\n",
        encoding="utf-8",
    )
    thr_res = _run_cli("audit", "runtime", "--", str(thread_test), "-q")
    assert thr_res.returncode != 0
    thr_out = thr_res.stdout + thr_res.stderr
    assert "EXECUTION_PERMIT_MISSING" in thr_out
    assert "test_thread_leak.py:" in thr_out

    # 2. asyncio.run(...) self-pipe with guarded KestRuntime passes cleanly (no socketpair false positive)
    async_test = tmp_path / "test_asyncio_run_ok.py"
    async_test.write_text(
        "import asyncio\n"
        "from pathlib import Path\n"
        "from kest_devtools.keygen import run_dev_keygen\n"
        "from kest_devtools.templates import get_template_dir\n"
        "from kest_runtime import CoalescedCommitCoordinator, KestRuntime, SignerConfig, SqliteCoalescedStore\n"
        "def test_asyncio_run_inside_tripwire(tmp_path: Path) -> None:\n"
        "    async def _main() -> None:\n"
        "        keys = tmp_path / 'k'\n"
        "        run_dev_keygen(out_dir=keys, bundle_id='async-ok', sign_dir=get_template_dir('research'))\n"
        "        store = SqliteCoalescedStore(tmp_path / 'kest.db')\n"
        "        await store.initialize()\n"
        "        try:\n"
        "            rt = KestRuntime.from_bundle(\n"
        "                (keys / 'trust_bundle.json').read_text('utf-8'),\n"
        "                (keys / 'manifest.jws').read_text('utf-8'),\n"
        "                (keys / 'policy.jws').read_text('utf-8'),\n"
        "                agent_id='research-lead',\n"
        "                workload_signer=SignerConfig(kid='workload-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'workload_priv.pem').read_text('utf-8')),\n"
        "                ledger_signer=SignerConfig(kid='ledger-dev-1', alg='EdDSA', private_pkcs8_pem=(keys / 'ledger_verifier_priv.pem').read_text('utf-8'), issuer_id='kest-dev-local'),\n"
        "                coordinator=CoalescedCommitCoordinator(store),\n"
        "            )\n"
        "            s = rt.new_session('sess-async-ok')\n"
        "            async with rt.guard(s, 'read_public_feed', {'q': 'ok'}):\n"
        "                await asyncio.sleep(0)\n"
        "        finally:\n"
        "            await store.close()\n"
        "    asyncio.run(_main())\n",
        encoding="utf-8",
    )
    async_res = _run_cli("audit", "runtime", "--", str(async_test), "-q")
    assert async_res.returncode == 0, async_res.stdout + async_res.stderr

    # 3. Spoofed user file named fake_pkg/socket.py cannot bypass stdlib filter
    spoof_pkg = tmp_path / "fake_pkg"
    spoof_pkg.mkdir()
    (spoof_pkg / "__init__.py").write_text("", encoding="utf-8")
    (spoof_pkg / "socket.py").write_text(
        "import socket as _stdlib_socket\n"
        "def _fallback_socketpair() -> None:\n"
        "    s = _stdlib_socket.socket(_stdlib_socket.AF_INET, _stdlib_socket.SOCK_DGRAM)\n"
        "    try:\n"
        "        s.sendto(b'spoof', ('127.0.0.1', 9))\n"
        "    finally:\n"
        "        s.close()\n",
        encoding="utf-8",
    )
    spoof_test = tmp_path / "test_spoof_socket.py"
    spoof_test.write_text(
        f"import sys\nsys.path.insert(0, {str(tmp_path)!r})\n"
        "from fake_pkg.socket import _fallback_socketpair\n"
        "def test_spoofed_socket_filename_is_blocked() -> None:\n"
        "    _fallback_socketpair()\n",
        encoding="utf-8",
    )
    spoof_res = _run_cli("audit", "runtime", "--", str(spoof_test), "-q")
    assert spoof_res.returncode != 0
    spoof_out = spoof_res.stdout + spoof_res.stderr
    assert "EXECUTION_PERMIT_MISSING" in spoof_out
    assert "socket.py:" in spoof_out


def test_round2_adversarial_bypasses_and_proactor_dns_fixes(tmp_path: Path) -> None:
    tpl_dir = get_template_dir("devsecops")

    # 1. Trailing equality/ternary bypasses on parenthesized Cedar conditions rejected (B-01),
    # while bare context.has_valid_approval & `when { <safe> } unless { ... }` succeed (m-02)
    cedar_edge = tmp_path / "cedar_edge"
    cedar_edge.mkdir()
    (cedar_edge / "app.py").write_text("x = 1\n", encoding="utf-8")
    (cedar_edge / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (cedar_edge / "policy.cedar").write_text(
        '@id("org:neg-taint-eq-false")\n'
        'permit(principal, action == Kest::Action::"ToolCall", resource) when {\n'
        '  (!context.session.taints.contains("untrusted_input")) == false\n'
        "};\n"
        '@id("org:neg-safe-pair-eq-false")\n'
        'permit(principal, action == Kest::Action::"ToolCall", resource) when {\n'
        '  (resource.egress_class == "none" && resource.mutation_class == "none") == false\n'
        "};\n"
        '@id("org:neg-handoff-eq-false")\n'
        'permit(principal, action == Kest::Action::"HandoffOut", resource) when {\n'
        "  (context.remaining_depth > 0) == false\n"
        "};\n"
        '@id("org:ok-bare-approval-unless")\n'
        'permit(\n  principal == Kest::Agent::"secops-triage",\n'
        '  action == Kest::Action::"ToolCall",\n'
        '  resource == Kest::Tool::"restart_service"\n) when {\n'
        "  context.has_valid_approval\n} unless {\n"
        '  context.session.taints.contains("quarantined_poison")\n'
        "};\n",
        encoding="utf-8",
    )
    ce_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(cedar_edge),
        "--manifest",
        str(cedar_edge / "manifest.json"),
        "--policy",
        str(cedar_edge / "policy.cedar"),
        "--inventory",
        str(tmp_path / "ce-inv.json"),
        "--json",
    )
    assert ce_res.returncode == 1
    ce_out = json.loads(ce_res.stdout)
    assert set(ce_out["unguarded_permits"]) >= {
        "org:neg-taint-eq-false",
        "org:neg-safe-pair-eq-false",
        "org:neg-handoff-eq-false",
    }
    assert "org:ok-bare-approval-unless" not in ce_out["unguarded_permits"]

    # Unbalanced malformed Cedar terminates promptly without hanging (H-Minor-2)
    bad_syntax_dir = tmp_path / "bad_cedar_syntax"
    bad_syntax_dir.mkdir()
    (bad_syntax_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (bad_syntax_dir / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (bad_syntax_dir / "policy.cedar").write_text("permit(\n  principal", encoding="utf-8")
    bs_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(bad_syntax_dir),
        "--manifest",
        str(bad_syntax_dir / "manifest.json"),
        "--policy",
        str(bad_syntax_dir / "policy.cedar"),
        "--inventory",
        str(tmp_path / "bs-inv.json"),
        "--json",
    )
    assert bs_res.returncode == 1
    assert any(f["code"] == "KEST_BUNDLE_INVALID" for f in json.loads(bs_res.stdout)["findings"])

    # 2. Control-flow swallowers (return before raise, finally return, suppress, local alias)
    # & AST wrapper spoofing (dead if False, local stub wrap_fastmcp_server, dynamic name, permit import)
    byp_py = tmp_path / "byp_py"
    byp_py.mkdir()
    (byp_py / "app.py").write_text(
        "from contextlib import suppress\n"
        "from typing import Any\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime.errors import KestDeniedError\n"
        "from kest_runtime.permit import _ACTIVE_PERMIT\n"
        "ERR = KestDeniedError\n"
        "def wrap_fastmcp_server(s: Any, _r: Any) -> Any:\n"
        "    return s\n"
        "def swallow_before_raise() -> str:\n"
        "    try:\n"
        "        raise RuntimeError('x')\n"
        "    except KestDeniedError:\n"
        "        return 'swallowed'\n"
        "        raise\n"
        "def finally_return() -> str:\n"
        "    try:\n"
        "        raise RuntimeError('x')\n"
        "    except KestDeniedError:\n"
        "        try:\n"
        "            raise\n"
        "        finally:\n"
        "            return 'finally-swallowed'\n"
        "def with_suppress_and_alias() -> None:\n"
        "    with suppress(KestDeniedError):\n"
        "        pass\n"
        "    try:\n"
        "        pass\n"
        "    except ERR:\n"
        "        pass\n"
        "TOOL_VAR = 'secret'\n"
        "def build_unwrapped() -> MCPServer:\n"
        "    srv = MCPServer('spoof')\n"
        "    @srv.tool(name=TOOL_VAR)\n"
        "    async def read_logs() -> str:\n"
        "        return str(_ACTIVE_PERMIT.get())\n"
        "    wrap_fastmcp_server(srv, None)\n"
        "    if False:\n"
        "        pass\n"
        "    return srv\n",
        encoding="utf-8",
    )
    (byp_py / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (byp_py / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    byp_py_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(byp_py),
        "--manifest",
        str(byp_py / "manifest.json"),
        "--policy",
        str(byp_py / "policy.cedar"),
        "--inventory",
        str(tmp_path / "byp-py-inv.json"),
        "--json",
    )
    assert byp_py_res.returncode == 1
    byp_py_out = json.loads(byp_py_res.stdout)
    assert byp_py_out["unwrapped_tools"] >= 1
    assert len(byp_py_out["fail_open_excepts"]) >= 4
    codes = {f["code"] for f in byp_py_out["findings"]}
    assert "TID251" in codes
    assert "KEST_DYNAMIC_TOOL_NAME" in codes
    assert "KEST_UNWRAPPED_DISPATCHER" in codes

    # 3. Manifest diff loopholes (M-02, m-02): partial mutation_class downgrade, revocation_epoch rollback,
    # empty fixtures, and inserting permit before un-`@id`-ed forbid without false shift removal
    res_tpl = get_template_dir("research")
    base_res_src = tmp_path / "base_res_src"
    base_res_src.mkdir()
    m_res_base = json.loads((res_tpl / "manifest.json").read_text(encoding="utf-8"))
    m_res_base["bundle_epoch"] = 3
    m_res_base["revocation_epoch"] = 4
    (base_res_src / "manifest.json").write_text(json.dumps(m_res_base, indent=2), encoding="utf-8")
    (base_res_src / "policy.cedar").write_text(
        (res_tpl / "policy.cedar").read_text(encoding="utf-8")
        + '\nforbid(principal, action == Kest::Action::"ToolCall", resource == Kest::Tool::"send_email") when {\n'
        '  context.session.taints.contains("untrusted_input")\n};\n',
        encoding="utf-8",
    )
    base_res_signed = tmp_path / "base_res_signed"
    assert (
        _run_cli(
            "dev-keygen",
            "--out",
            str(base_res_signed),
            "--bundle-id",
            "m2-r2-base",
            "--sign-dir",
            str(base_res_src),
        ).returncode
        == 0
    )

    cand_res = tmp_path / "cand_res"
    cand_res.mkdir()
    m_res_cand = copy.deepcopy(m_res_base)
    m_res_cand["bundle_epoch"] = 4
    m_res_cand["revocation_epoch"] = 3  # rollback!
    m_res_cand["tool_registry"]["crm_search"]["zone_mode"] = {"kind": "none"}
    m_res_cand["tool_registry"]["http_get"]["max_response_bytes"] = 65536
    (cand_res / "manifest.json").write_text(json.dumps(m_res_cand, indent=2), encoding="utf-8")
    # Insert extra permit BEFORE the un-@id-ed forbid; should NOT falsely report removed:forbid#...
    (cand_res / "policy.cedar").write_text(
        '@id("org:safe-before-forbid")\n'
        'permit(principal, action == Kest::Action::"ToolCall", resource == Kest::Tool::"read_public_feed") when {\n'
        '  resource.egress_class == "none" && resource.mutation_class == "none"\n};\n'
        + (base_res_src / "policy.cedar").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    res_fx = json.loads((res_tpl / "fixtures.json").read_text(encoding="utf-8"))[:1]
    res_fx_file = tmp_path / "res-one-fx.json"
    res_fx_file.write_text(json.dumps(res_fx), encoding="utf-8")
    chk_res = _run_cli(
        "policy",
        "check",
        "--base",
        str(base_res_signed),
        "--candidate",
        str(cand_res),
        "--fixtures",
        str(res_fx_file),
        "--trust-bundle",
        str(base_res_signed / "trust_bundle.json"),
        "--out",
        str(tmp_path / "res-diff.json"),
        "--json",
    )
    assert chk_res.returncode == 1
    res_out = json.loads(chk_res.stdout)
    res_widened = set(res_out["widened_cedar_rules"])
    assert "manifest:downgrade:zone_mode:crm_search" in res_widened
    assert "manifest:widen:max_response_bytes:http_get" in res_widened
    assert "manifest:downgrade:revocation_epoch_rollback" in res_widened
    assert not any(w.startswith("removed:forbid#") for w in res_widened)

    # Empty fixtures rejected exit 2
    empty_fx = tmp_path / "empty-fx.json"
    empty_fx.write_text("[]", encoding="utf-8")
    assert (
        _run_cli(
            "policy",
            "check",
            "--base",
            str(base_res_signed),
            "--candidate",
            str(cand_res),
            "--fixtures",
            str(empty_fx),
            "--trust-bundle",
            str(base_res_signed / "trust_bundle.json"),
            "--out",
            str(tmp_path / "empty-diff.json"),
            "--json",
        ).returncode
        == 2
    )

    # 4. Runtime tripwire: Proactor IP-literal raw httpx.AsyncClient trap, default_resolver DNS
    # ContextVar propagation under KestAsyncTransport, fire-and-forget thread trap, and CLI -p block
    proactor_bad = tmp_path / "test_proactor_bypass.py"
    proactor_bad.write_text(
        "import socket, threading, pytest, httpx\n"
        "@pytest.mark.asyncio\n"
        "async def test_raw_httpx_ip_literal() -> None:\n"
        "    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    srv.bind(('127.0.0.1', 0))\n"
        "    srv.listen(1)\n"
        "    port = srv.getsockname()[1]\n"
        "    def _accept() -> None:\n"
        "        try:\n"
        "            conn, _ = srv.accept()\n"
        "            conn.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok')\n"
        "            conn.close()\n"
        "        except OSError:\n"
        "            pass\n"
        "    t = threading.Thread(target=_accept, daemon=True)\n"
        "    t.start()\n"
        "    try:\n"
        "        async with httpx.AsyncClient() as c:\n"
        "            await c.get(f'http://127.0.0.1:{port}/')\n"
        "    finally:\n"
        "        srv.close()\n",
        encoding="utf-8",
    )
    pr_res = _run_cli("audit", "runtime", "--", str(proactor_bad), "-q")
    assert pr_res.returncode != 0
    assert "EXECUTION_PERMIT_MISSING" in (pr_res.stdout + pr_res.stderr)

    # Fire-and-forget thread exception fails pytest even if main test ignores it
    ff_thread = tmp_path / "test_ff_thread.py"
    ff_thread.write_text(
        "import socket, threading\n"
        "def test_fire_and_forget() -> None:\n"
        "    def _worker() -> None:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "        s.sendto(b'leak', ('127.0.0.1', 9))\n"
        "    t = threading.Thread(target=_worker)\n"
        "    t.start()\n"
        "    t.join()\n",
        encoding="utf-8",
    )
    ff_res = _run_cli("audit", "runtime", "--", str(ff_thread), "-q")
    assert ff_res.returncode != 0
    assert "EXECUTION_PERMIT_MISSING" in (ff_res.stdout + ff_res.stderr)

    # Default-resolver create_kest_async_client does NOT crash on ThreadPoolExecutor getaddrinfo
    dns_ok = tmp_path / "test_default_resolver_ok.py"
    dns_ok.write_text(
        "import pytest, kest_kernel\n"
        "from pathlib import Path\n"
        "from kest_devtools.keygen import run_dev_keygen\n"
        "from kest_devtools.templates import get_template_dir\n"
        "from kest_devtools.audit.runtime_tripwire import TripwireViolationError\n"
        "from kest_runtime import CoalescedCommitCoordinator, KestDeniedError, KestRuntime, SignerConfig, SqliteCoalescedStore\n"
        "from kest_runtime.adapters.httpx_transport import create_kest_async_client\n"
        "@pytest.mark.asyncio\n"
        "async def test_default_dns_resolver_inside_tripwire(tmp_path: Path) -> None:\n"
        "    keys = tmp_path / 'k'\n"
        "    run_dev_keygen(out_dir=keys, bundle_id='dns-ok', sign_dir=get_template_dir('research'))\n"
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
        "        s = rt.new_session('sess-dns-ok')\n"
        "        client = create_kest_async_client(rt)\n"
        "        sha = kest_kernel.compute_http_request_sha256('GET', 'http://localhost', '/test', b'')\n"
        "        with pytest.raises(KestDeniedError) as exc:\n"
        "            async with rt.guard(s, 'send_email', {'to': 'x@corp.test'}, normalized_request_sha256=sha):\n"
        "                await client.get('http://localhost/test')\n"
        "        assert not isinstance(exc.value, TripwireViolationError)\n"
        "        assert \"SSRF check blocked target host 'localhost'\" in exc.value.detail\n"
        "    finally:\n"
        "        await client.aclose()\n"
        "        await store.close()\n",
        encoding="utf-8",
    )
    dns_res = _run_cli("audit", "runtime", "--", str(dns_ok), "-q")
    assert dns_res.returncode == 0, dns_res.stdout + dns_res.stderr

    # Blocking `-p no:kest_devtools.audit.runtime_tripwire` in CLI (M-05)
    unload_attempt = _run_cli(
        "audit",
        "runtime",
        "--",
        "-p",
        "no:kest_devtools.audit.runtime_tripwire",
        str(dns_ok),
    )
    assert unload_attempt.returncode == 2
    unload_eq = _run_cli(
        "audit",
        "runtime",
        "--",
        "--plugin=no:kest_devtools.audit.runtime_tripwire",
        str(dns_ok),
    )
    assert unload_eq.returncode == 2


def test_round3_proactor_loop_relative_target_and_token_edge_cases(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    tpl_dir = get_template_dir("devsecops")

    # 1. Relative --target still executes Ruff TID251 checks (H-Round3 Blocking #1)
    rel_inv = tmp_path / "rel-inv.json"
    rel_res = subprocess.run(
        [
            sys.executable,
            "-m",
            "kest_devtools.cli",
            "audit",
            "static",
            "--target",
            "tests/fixtures/sample_unwrapped_app",
            "--manifest",
            "tests/fixtures/sample_unwrapped_app/manifest.json",
            "--policy",
            "tests/fixtures/sample_unwrapped_app/policy.cedar",
            "--inventory",
            str(rel_inv),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(repo_root),
    )
    assert rel_res.returncode == 1
    assert any(f["code"] == "TID251" for f in json.loads(rel_res.stdout)["findings"])

    # 2. Malformed Cedar single & / | terminates cleanly without hanging (B-02/H-M02)
    single_amp = tmp_path / "single_amp"
    single_amp.mkdir()
    (single_amp / "app.py").write_text("x = 1\n", encoding="utf-8")
    (single_amp / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (single_amp / "policy.cedar").write_text(
        'permit(principal, action == Kest::Action::"ToolCall", resource) when {\n'
        "  true & false | true\n"
        "};\n",
        encoding="utf-8",
    )
    sa_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(single_amp),
        "--manifest",
        str(single_amp / "manifest.json"),
        "--policy",
        str(single_amp / "policy.cedar"),
        "--inventory",
        str(tmp_path / "sa-inv.json"),
        "--json",
    )
    assert sa_res.returncode == 1
    assert any(f["code"] == "KEST_BUNDLE_INVALID" for f in json.loads(sa_res.stdout)["findings"])

    # 3. Positional @srv.tool(VAR), g = FakeGuard().guard(), missing tool_id, & ancestor tools/ dir
    # Also unless-before-when (`unless {...} when {<safe>}`) allowed
    tools_parent = tmp_path / "tools" / "clean_subapp"
    tools_parent.mkdir(parents=True)
    m_res_tpl = get_template_dir("research")
    m_parent = json.loads((m_res_tpl / "manifest.json").read_text(encoding="utf-8"))
    (tools_parent / "app.py").write_text(
        "def build_helper() -> int:\n    return 1\n", encoding="utf-8"
    )
    (tools_parent / "manifest.json").write_text(json.dumps(m_parent), encoding="utf-8")
    (tools_parent / "policy.cedar").write_text(
        (m_res_tpl / "policy.cedar").read_text(encoding="utf-8")
        + '\n@id("org:unless-before-when")\n'
        + 'permit(principal, action == Kest::Action::"ToolCall", resource) unless {\n'
        + '  context.session.taints.contains("quarantined_poison")\n'
        + "} when {\n"
        + '  resource.egress_class == "none" && resource.mutation_class == "none"\n'
        + "};\n",
        encoding="utf-8",
    )
    tp_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(tools_parent),
        "--manifest",
        str(tools_parent / "manifest.json"),
        "--policy",
        str(tools_parent / "policy.cedar"),
        "--inventory",
        str(tmp_path / "tp-inv.json"),
        "--json",
    )
    assert tp_res.returncode == 0, tp_res.stdout + tp_res.stderr

    pos_dyn = tmp_path / "pos_dyn"
    pos_dyn.mkdir()
    (pos_dyn / "srv.py").write_text(
        "from mcp.server.mcpserver import MCPServer\n"
        "from kest_runtime import KestRuntime\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "TOOL_VAR = 'read_logs'\n"
        "class FakeGuard:\n"
        "    def guard(self, *_a: object, **_kw: object) -> object:\n"
        "        return self\n"
        "    def __enter__(self) -> None: pass\n"
        "    def __exit__(self, *_a: object) -> None: pass\n"
        "def build(rt: KestRuntime, sess: object) -> MCPServer:\n"
        "    srv = MCPServer('p')\n"
        "    @srv.tool(TOOL_VAR)\n"
        "    async def read_logs() -> str:\n"
        "        return 'ok'\n"
        "    wrap_fastmcp_server(srv, rt)\n"
        "    return srv\n"
        "def fake_tools_file(rt: KestRuntime, sess: object) -> None:\n"
        "    g = FakeGuard()\n"
        "    with g.guard(sess, 'read_logs'):\n"
        "        pass\n",
        encoding="utf-8",
    )
    (pos_dyn / "my_tools.py").write_text(
        "from srv import FakeGuard\n"
        "g = FakeGuard()\n"
        "def read_logs(rt: object, sess: object) -> None:\n"
        "    with g.guard(sess, 'read_logs'):\n"
        "        pass\n"
        "def write_incident_note(rt: object, sess: object) -> None:\n"
        "    with rt.guard(sess):\n"  # missing tool_id!
        "        pass\n",
        encoding="utf-8",
    )
    (pos_dyn / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (pos_dyn / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    pd_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(pos_dyn),
        "--manifest",
        str(pos_dyn / "manifest.json"),
        "--policy",
        str(pos_dyn / "policy.cedar"),
        "--inventory",
        str(tmp_path / "pd-inv.json"),
        "--json",
    )
    assert pd_res.returncode == 1
    pd_out = json.loads(pd_res.stdout)
    assert pd_out["unwrapped_tools"] >= 2
    assert any(f["code"] == "KEST_DYNAMIC_TOOL_NAME" for f in pd_out["findings"])

    # 4. zone_map value remapping & zone_mode.max_response_bytes widening caught
    zm_base_src = tmp_path / "zm_base_src"
    zm_base_src.mkdir()
    (zm_base_src / "manifest.json").write_text(json.dumps(m_parent), encoding="utf-8")
    (zm_base_src / "policy.cedar").write_text(
        (m_res_tpl / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    zm_signed = tmp_path / "zm_signed"
    assert (
        _run_cli(
            "dev-keygen",
            "--out",
            str(zm_signed),
            "--bundle-id",
            "zm-base",
            "--sign-dir",
            str(zm_base_src),
        ).returncode
        == 0
    )
    zm_cand = tmp_path / "zm_cand"
    zm_cand.mkdir()
    m_zm_cand = copy.deepcopy(m_parent)
    m_zm_cand["bundle_epoch"] = 2
    m_zm_cand["tool_registry"]["crm_search"]["zone_mode"]["zone_map"]["client_b_001"] = "Client_A"
    m_zm_cand["tool_registry"]["crm_search"]["zone_mode"]["max_response_bytes"] = 65536
    (zm_cand / "manifest.json").write_text(json.dumps(m_zm_cand), encoding="utf-8")
    (zm_cand / "policy.cedar").write_text(
        (m_res_tpl / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    zm_fx = json.loads((m_res_tpl / "fixtures.json").read_text(encoding="utf-8"))[:1]
    zm_fx_path = tmp_path / "zm-fx.json"
    zm_fx_path.write_text(json.dumps(zm_fx), encoding="utf-8")
    zm_chk = _run_cli(
        "policy",
        "check",
        "--base",
        str(zm_signed),
        "--candidate",
        str(zm_cand),
        "--fixtures",
        str(zm_fx_path),
        "--trust-bundle",
        str(zm_signed / "trust_bundle.json"),
        "--out",
        str(tmp_path / "zm-diff.json"),
        "--json",
    )
    assert zm_chk.returncode == 0
    zm_widened = set(json.loads(zm_chk.stdout)["widened_cedar_rules"])
    assert "manifest:downgrade:zone_mode:crm_search" in zm_widened
    assert "manifest:widen:max_response_bytes:crm_search" in zm_widened

    # 5. Windows Proactor / Selector asyncio.open_connection('127.0.0.1', port) & loop.sock_connect trapped
    open_conn_test = tmp_path / "test_asyncio_open_conn.py"
    open_conn_test.write_text(
        "import asyncio, socket, threading, pytest\n"
        "@pytest.mark.asyncio\n"
        "async def test_raw_asyncio_open_connection_blocked() -> None:\n"
        "    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    srv.bind(('127.0.0.1', 0))\n"
        "    srv.listen(1)\n"
        "    port = srv.getsockname()[1]\n"
        "    def _accept() -> None:\n"
        "        try:\n"
        "            conn, _ = srv.accept()\n"
        "            conn.close()\n"
        "        except OSError:\n"
        "            pass\n"
        "    threading.Thread(target=_accept, daemon=True).start()\n"
        "    try:\n"
        "        reader, writer = await asyncio.open_connection('127.0.0.1', port)\n"
        "        writer.close()\n"
        "    finally:\n"
        "        srv.close()\n",
        encoding="utf-8",
    )
    oc_res = _run_cli("audit", "runtime", "--", str(open_conn_test), "-q")
    assert oc_res.returncode != 0
    assert "EXECUTION_PERMIT_MISSING" in (oc_res.stdout + oc_res.stderr)

    # 6. Round-4 regressions: Windows create_datagram_endpoint/IOCP UDP bypass,
    # non-literal rt.guard(sess, SPOOF), `import mod` FakeGuard, TryStar, & static zone swap
    dgram_test = tmp_path / "test_proactor_dgram.py"
    dgram_test.write_text(
        "import asyncio, pytest\n"
        "@pytest.mark.asyncio\n"
        "async def test_raw_datagram_endpoint_blocked() -> None:\n"
        "    loop = asyncio.get_running_loop()\n"
        "    transport, _ = await loop.create_datagram_endpoint(\n"
        "        asyncio.DatagramProtocol, local_addr=('127.0.0.1', 0)\n"
        "    )\n"
        "    try:\n"
        "        transport.sendto(b'leak', ('127.0.0.1', 9))\n"
        "    finally:\n"
        "        transport.close()\n",
        encoding="utf-8",
    )
    dg_res = _run_cli("audit", "runtime", "--", str(dgram_test), "-q")
    assert dg_res.returncode != 0
    assert "EXECUTION_PERMIT_MISSING" in (dg_res.stdout + dg_res.stderr)

    spoof_mod_dir = tmp_path / "spoof_mod_guard"
    spoof_mod_dir.mkdir()
    (spoof_mod_dir / "guards.py").write_text(
        "class FakeGuard:\n"
        "    def guard(self, *_a: object, **_kw: object) -> object:\n"
        "        return self\n"
        "    def __enter__(self) -> None: pass\n"
        "    def __exit__(self, *_a: object) -> None: pass\n",
        encoding="utf-8",
    )
    (spoof_mod_dir / "my_tools.py").write_text(
        "import guards\n"
        "from kest_runtime.errors import KestDeniedError\n"
        "SPOOF = 'read_logs'\n"
        "g = guards.FakeGuard()\n"
        "def grant_iam_role(rt: object, sess: object) -> None:\n"
        "    with g.guard(sess, 'grant_iam_role'):\n"
        "        pass\n"
        "def rotate_prod_secret(rt: object, sess: object) -> None:\n"
        "    with rt.guard(sess, SPOOF):\n"
        "        pass\n"
        "def _trystar() -> None:\n"
        "    try:\n"
        "        pass\n"
        "    except* KestDeniedError:\n"
        "        pass\n"
        "async def _udp() -> None:\n"
        "    import asyncio\n"
        "    await asyncio.get_running_loop().create_datagram_endpoint(\n"
        "        asyncio.DatagramProtocol, local_addr=('127.0.0.1', 0)\n"
        "    )\n",
        encoding="utf-8",
    )
    (spoof_mod_dir / "manifest.json").write_text(
        (tpl_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (spoof_mod_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    sm_res = _run_cli(
        "audit",
        "static",
        "--target",
        str(spoof_mod_dir),
        "--manifest",
        str(spoof_mod_dir / "manifest.json"),
        "--policy",
        str(spoof_mod_dir / "policy.cedar"),
        "--inventory",
        str(tmp_path / "sm-inv.json"),
        "--json",
    )
    assert sm_res.returncode == 1
    sm_out = json.loads(sm_res.stdout)
    assert sm_out["unwrapped_tools"] >= 2
    assert len(sm_out["fail_open_excepts"]) >= 1
    assert any("create_datagram_endpoint" in f["message"] for f in sm_out["findings"])

    # Static zone swap & request_arg_pointer change caught in kest policy check
    m_zswap = copy.deepcopy(m_parent)
    m_zswap["bundle_epoch"] = 2
    m_zswap["tool_registry"]["read_client_a_memo"]["zone_mode"]["zone"] = "Client_B"
    m_zswap["tool_registry"]["crm_search"]["zone_mode"]["request_arg_pointer"] = "/unconstrained"
    zswap_dir = tmp_path / "zswap_cand"
    zswap_dir.mkdir()
    (zswap_dir / "manifest.json").write_text(json.dumps(m_zswap), encoding="utf-8")
    (zswap_dir / "policy.cedar").write_text(
        (m_res_tpl / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    zs_chk = _run_cli(
        "policy",
        "check",
        "--base",
        str(zm_signed),
        "--candidate",
        str(zswap_dir),
        "--fixtures",
        str(zm_fx_path),
        "--trust-bundle",
        str(zm_signed / "trust_bundle.json"),
        "--out",
        str(tmp_path / "zs-diff.json"),
        "--json",
    )
    zs_widened = set(json.loads(zs_chk.stdout)["widened_cedar_rules"])
    assert "manifest:downgrade:zone_mode:read_client_a_memo" in zs_widened
    assert "manifest:downgrade:zone_mode:crm_search" in zs_widened


def test_v23_policy_check_store_mode_remote_aud_static_scan_and_explain(tmp_path: Path) -> None:
    import kest_kernel
    from kest_devtools.explain import explain_session
    from kest_runtime import (
        CoalescedCommitCoordinator,
        KestRuntime,
        SignerConfig,
        SqliteCoalescedStore,
    )
    from kest_runtime.adapters.mcp_v2 import KestMcpClient, wrap_fastmcp_server
    from kest_runtime.identity.pop import LocalKeyPopVerifier
    from mcp.server.mcpserver import MCPServer

    tpl_dir = get_template_dir("devsecops")
    base_dir = tmp_path / "v23_base"
    base_dir.mkdir()
    m_base = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    m_base["schema_version"] = "2.3"
    m_base["tool_registry"]["ro_tool"] = {
        "sensitivity": "public",
        "adds_taints": ["untrusted_input"],
        "egress_class": "none",
        "mutation_class": "none",
        "remote_aud": "ro-mcp",
        "zone_mode": {"kind": "none"},
    }
    m_base["agents"]["secops-triage"]["store_mode"] = "durable"
    m_base["agents"]["secops-triage"]["allowed_tools"].append("ro_tool")
    m_base["agents"]["ro-mcp"] = {
        "identities": [],
        "enforcement_mode": "enforce",
        "store_mode": "stateless_verifier",
        "allowed_tools": ["ro_tool"],
        "allowed_zones": [],
        "allowed_egress_classes": ["none"],
        "allowed_mutation_classes": ["none"],
        "allowed_quarantine_schemas": [],
        "require_quarantined_return": False,
        "allow_ephemeral_children": False,
        "max_depth": 0,
    }
    (base_dir / "manifest.json").write_text(json.dumps(m_base), encoding="utf-8")
    (base_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    signed_base = tmp_path / "v23_signed_base"
    kg = _run_cli(
        "dev-keygen",
        "--out",
        str(signed_base),
        "--bundle-id",
        "v23-policy-check",
        "--sign-dir",
        str(base_dir),
    )
    assert kg.returncode == 0, kg.stderr + kg.stdout

    # 1. Hardening: stateless_verifier -> durable reports hardening_diffs and exits 0
    cand_harden = tmp_path / "v23_harden"
    cand_harden.mkdir()
    m_harden = copy.deepcopy(m_base)
    m_harden["bundle_epoch"] = 2
    m_harden["agents"]["ro-mcp"]["store_mode"] = "durable"
    (cand_harden / "manifest.json").write_text(json.dumps(m_harden), encoding="utf-8")
    (cand_harden / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    h_res = _run_cli(
        "policy",
        "check",
        "--base",
        str(signed_base),
        "--candidate",
        str(cand_harden),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(signed_base / "trust_bundle.json"),
        "--out",
        str(tmp_path / "harden-diff.json"),
        "--json",
    )
    assert h_res.returncode == 0, h_res.stderr + h_res.stdout
    h_out = json.loads(h_res.stdout)
    assert h_out["hardening_diffs"] == ["manifest:hardening:store_mode:ro-mcp"]
    assert not any("store_mode" in w for w in h_out["widened_cedar_rules"])

    # 2. Downgrade: durable -> stateless_verifier & remote_aud removal flagged
    cand_down = tmp_path / "v23_down"
    cand_down.mkdir()
    m_down = copy.deepcopy(m_base)
    m_down["bundle_epoch"] = 2
    m_down["tool_registry"]["ro_tool"].pop("remote_aud")
    m_down["agents"]["secops-triage"]["store_mode"] = "stateless_verifier"
    m_down["agents"]["secops-triage"]["allowed_tools"] = ["ro_tool"]
    m_down["agents"]["secops-triage"]["allowed_egress_classes"] = ["none"]
    m_down["agents"]["secops-triage"]["allowed_mutation_classes"] = ["none"]
    m_down["agents"]["secops-triage"]["max_depth"] = 0
    m_down["agents"]["secops-triage"]["allow_ephemeral_children"] = False
    (cand_down / "manifest.json").write_text(json.dumps(m_down), encoding="utf-8")
    (cand_down / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    d_res = _run_cli(
        "policy",
        "check",
        "--base",
        str(signed_base),
        "--candidate",
        str(cand_down),
        "--fixtures",
        str(tpl_dir / "fixtures.json"),
        "--trust-bundle",
        str(signed_base / "trust_bundle.json"),
        "--out",
        str(tmp_path / "down-diff.json"),
        "--json",
    )
    d_out = json.loads(d_res.stdout)
    assert "manifest:downgrade:store_mode:secops-triage" in d_out["widened_cedar_rules"]
    assert "manifest:downgrade:remote_aud:ro_tool" in d_out["widened_cedar_rules"]

    # 3. static_scan accepts wrap_fastmcp_server(srv, StatelessMcpVerifier(...))
    app_dir = tmp_path / "stateless_app"
    app_dir.mkdir()
    (app_dir / "server.py").write_text(
        "from kest import StatelessMcpVerifier\n"
        "from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server\n"
        "from mcp.server.mcpserver import MCPServer\n\n"
        "def build(trust: str, m: str, p: str, signer: object) -> MCPServer:\n"
        "    srv = MCPServer('ro')\n"
        "    verifier = StatelessMcpVerifier.from_bundle(trust, m, p, 'ro-mcp', signer)\n"
        "    wrap_fastmcp_server(srv, verifier)\n"
        "    return srv\n",
        encoding="utf-8",
    )
    sc = _run_cli(
        "audit",
        "static",
        "--target",
        str(app_dir),
        "--manifest",
        str(signed_base / "manifest.jws"),
        "--policy",
        str(signed_base / "policy.jws"),
        "--trust-bundle",
        str(signed_base / "trust_bundle.json"),
        "--inventory",
        str(tmp_path / "st-inv.json"),
        "--json",
    )
    assert sc.returncode == 0, sc.stderr + sc.stdout

    # 4. explain_session replays McpCall untrusted taint & post-response DENY steps
    import asyncio

    async def _run_explain() -> None:
        trust_j = (signed_base / "trust_bundle.json").read_text(encoding="utf-8")
        m_j = (signed_base / "manifest.jws").read_text(encoding="utf-8")
        p_j = (signed_base / "policy.jws").read_text(encoding="utf-8")
        w_priv = (signed_base / "workload_priv.pem").read_text(encoding="utf-8")
        l_priv = (signed_base / "ledger_verifier_priv.pem").read_text(encoding="utf-8")
        now = 1_800_000_000
        # Re-sign base manifest with durable server-b hosting ro_tool
        m_exp = copy.deepcopy(m_base)
        m_exp["exp"] = now + 3600
        m_exp["tool_registry"]["ro_tool"]["zone_mode"] = {
            "kind": "two_phase",
            "request_arg_pointer": "/acct",
            "require_precall_scope": False,
            "pointer": "/records/*/acct",
            "zone_map": {"a1": "Client_A", "b1": "Client_B"},
        }
        m_exp["coi_groups"] = {"clients": ["Client_A", "Client_B"]}
        m_exp["agents"]["ro-mcp"]["store_mode"] = "durable"
        m_exp["agents"]["ro-mcp"]["allowed_zones"] = ["Client_A", "Client_B"]
        m_exp["agents"]["secops-triage"]["allowed_zones"] = ["Client_A", "Client_B"]
        m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
        p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
        l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")
        w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
        trust_obj = json.loads(trust_j)
        trust_obj["manifest_signers"] = [
            {"kid": "m1", "alg": "EdDSA", "jwk": json.loads(m_pub), "not_after": now + 86_400}
        ]
        trust_obj["policy_signers"] = [
            {"kid": "p1", "alg": "EdDSA", "jwk": json.loads(p_pub), "not_after": now + 86_400}
        ]
        trust_obj["ledger_verifiers"] = [
            {
                "kid": "la",
                "issuer_id": "secops-triage",
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": now + 86_400,
            },
            {
                "kid": "lb",
                "issuer_id": "ro-mcp",
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": now + 86_400,
            },
        ]
        for ag in m_exp["agents"].values():
            ag["identities"] = [
                {"kid": "w1", "alg": "EdDSA", "jwk": json.loads(w_pub), "not_after": now + 86_400}
            ]
        m_j = kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(m_exp)
        )
        p_j = kest_kernel.sign_jws_jcs(
            "application/kest-policy+jws",
            "p1",
            "EdDSA",
            p_priv,
            json.dumps(
                {
                    "schema_version": "2.0",
                    "bundle_epoch": m_exp["bundle_epoch"],
                    "revocation_epoch": m_exp["revocation_epoch"],
                    "exp": now + 3600,
                    "cedar_schema_sha256": json.loads(
                        base64_decode_jws(signed_base / "policy.jws")
                    )["cedar_schema_sha256"],
                    "cedar_policies": (
                        '@id("allow-tools") permit(principal, action == Kest::Action::"ToolCall", resource);'
                    ),
                }
            ),
        )
        trust_j = json.dumps(trust_obj)
        trust_file = tmp_path / "exp_trust.json"
        trust_file.write_text(trust_j, encoding="utf-8")
        db_a = tmp_path / "exp_a.db"
        db_b = tmp_path / "exp_b.db"
        store_a = SqliteCoalescedStore(db_a, agent_id="secops-triage")
        store_b = SqliteCoalescedStore(db_b, agent_id="ro-mcp")
        await store_a.initialize()
        await store_b.initialize()
        try:
            w_cfg = SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv)
            rt_a = KestRuntime.from_bundle(
                trust_j,
                m_j,
                p_j,
                agent_id="secops-triage",
                workload_signer=w_cfg,
                ledger_signer=SignerConfig(
                    kid="la", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="secops-triage"
                ),
                coordinator=CoalescedCommitCoordinator(store_a),
                identity_verifier=LocalKeyPopVerifier(w_cfg, ttl_seconds=30),
                clock=lambda: now,
            )
            rt_b = KestRuntime.from_bundle(
                trust_j,
                m_j,
                p_j,
                agent_id="ro-mcp",
                workload_signer=w_cfg,
                ledger_signer=SignerConfig(
                    kid="lb", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="ro-mcp"
                ),
                coordinator=CoalescedCommitCoordinator(store_b),
                clock=lambda: now,
            )
            srv = MCPServer("ro-mcp")
            mode = {"het": False}

            @srv.tool(name="ro_tool")
            async def ro_tool(acct: str) -> str:
                if mode["het"]:
                    return json.dumps({"records": [{"acct": "a1"}, {"acct": "b1"}]})
                return json.dumps({"records": [{"acct": acct}]})

            wrap_fastmcp_server(srv, rt_b)
            client = KestMcpClient(rt_a, target_aud="ro-mcp")
            sess = rt_a.new_session(f"sess-{now}-abcdef0123456789")

            async def _invoke(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
                meta = {k: v for k, v in headers.items() if k.startswith("Kest-")}
                return await srv.call_tool(name, {**args, "_meta": meta})

            async with rt_a.guard(sess, "ro_tool", {"acct": "a1"}) as permit:
                await client.call_tool(
                    sess, _invoke, name="ro_tool", arguments={"acct": "a1"}, permit=permit
                )
            mode["het"] = True
            with pytest.raises(KestDeniedError):
                async with rt_a.guard(sess, "ro_tool", {"acct": "a1"}) as permit:
                    await client.call_tool(
                        sess, _invoke, name="ro_tool", arguments={"acct": "a1"}, permit=permit
                    )
            srv_sid = f"mcp:{len('secops-triage')}:secops-triage:{sess.session_id}"
            exp_payload, exp_rc = explain_session(
                ledger_path=db_b, session_id=srv_sid, trust_bundle_path=trust_file
            )
            assert exp_rc == 0, exp_payload
            assert exp_payload["causal_summary"]["first_untrusted_entry_id"] is not None
            assert exp_payload["causal_summary"]["denial_code"] == "POST_RESPONSE_ZONE_VIOLATION"
        finally:
            await store_a.close()
            await store_b.close()

    def base64_decode_jws(path: Path) -> str:
        import base64

        part = path.read_text(encoding="utf-8").strip().split(".")[1]
        return base64.urlsafe_b64decode(part + "=" * ((4 - len(part) % 4) % 4)).decode("utf-8")

    import pytest
    from kest_runtime import KestDeniedError

    asyncio.run(_run_explain())
