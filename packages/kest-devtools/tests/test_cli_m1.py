from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_devtools.keygen import (
    DevtoolsUsageError,
)
from kest_devtools.skills_install import install_skills
from kest_devtools.templates import get_template_dir
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)

CANONICAL_CEDAR_SCHEMA = """namespace Kest {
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
SCHEMA_SHA = hashlib.sha256(CANONICAL_CEDAR_SCHEMA.encode("utf-8")).hexdigest()


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(cwd) if cwd is not None else None,
    )


def _setup_signed_keys(tmp_path: Path, template: str = "research") -> dict[str, Any]:
    keys_dir = tmp_path / "keys"
    tpl_dir = get_template_dir(template)
    res = _run_cli(
        "dev-keygen",
        "--out",
        str(keys_dir),
        "--bundle-id",
        f"test-{template}",
        "--sign-dir",
        str(tpl_dir),
    )
    assert res.returncode == 0, res.stderr + res.stdout
    return dict(json.loads(res.stdout))


def test_dev_keygen_outputs_and_signs_templates(tmp_path: Path) -> None:
    keys_dir = tmp_path / "dev-keys"
    tpl_dir = get_template_dir("research")
    # Templates directory itself must never contain pre-signed .jws files
    assert list(tpl_dir.glob("*.jws")) == []

    # Copy template + plant a stale dummy .jws in copy to verify --sign-dir ignores it
    copied_tpl = tmp_path / "tpl-copy"
    copied_tpl.mkdir(parents=True)
    for fname in ("manifest.json", "policy.cedar", "fixtures.json"):
        (copied_tpl / fname).write_text((tpl_dir / fname).read_text(encoding="utf-8"), "utf-8")
    (copied_tpl / "manifest.jws").write_text("stale.dummy.jws", encoding="utf-8")

    res = _run_cli(
        "dev-keygen",
        "--out",
        str(keys_dir),
        "--bundle-id",
        "org-poc-local",
        "--sign-dir",
        str(copied_tpl),
    )
    assert res.returncode == 0, res.stderr + res.stdout
    assert "BEGIN PRIVATE KEY" not in res.stdout

    expected_files = (
        "trust_bundle.json",
        "workload_priv.pem",
        "manifest_signer_priv.pem",
        "policy_signer_priv.pem",
        "approval_signer_priv.pem",
        "ledger_verifier_priv.pem",
        "manifest.jws",
        "policy.jws",
    )
    for fname in expected_files:
        assert (keys_dir / fname).is_file(), f"Missing generated artifact: {fname}"

    # Stale JWS in sign-dir must remain untouched (signed outputs written strictly to --out)
    assert (copied_tpl / "manifest.jws").read_text(encoding="utf-8") == "stale.dummy.jws"

    trust_raw = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    trust = json.loads(trust_raw)
    assert trust["bundle_id"] == "org-poc-local"
    assert '"d"' not in trust_raw
    for group_name in (
        "manifest_signers",
        "policy_signers",
        "approval_signers",
        "ledger_verifiers",
    ):
        assert len(trust[group_name]) == 1
        assert trust[group_name][0]["alg"] == "EdDSA"
        assert trust[group_name][0]["not_after"] > 1_700_000_000

    # CompiledBundle must verify signed outputs cleanly
    manifest_src = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    bundle = kest_kernel.CompiledBundle.from_bundles(
        trust_raw,
        (keys_dir / "manifest.jws").read_text(encoding="utf-8"),
        (keys_dir / "policy.jws").read_text(encoding="utf-8"),
        min(1_700_000_000, int(manifest_src["exp"]) - 10),
    )
    assert bundle.bundle_epoch == int(manifest_src["bundle_epoch"])
    assert bundle.revocation_epoch == int(manifest_src["revocation_epoch"])

    # Missing sign-dir exits 2
    bad = _run_cli(
        "dev-keygen",
        "--out",
        str(tmp_path / "bad-keys"),
        "--sign-dir",
        str(tmp_path / "missing-tpl"),
    )
    assert bad.returncode == 2


def test_manifest_verify_schema_agent_and_failures(tmp_path: Path) -> None:
    _setup_signed_keys(tmp_path, "research")
    keys_dir = tmp_path / "keys"
    trust_path = keys_dir / "trust_bundle.json"
    manifest_path = keys_dir / "manifest.jws"
    policy_path = keys_dir / "policy.jws"

    ok = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(manifest_path),
        "--policy",
        str(policy_path),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert ok.returncode == 0, ok.stderr + ok.stdout
    payload = json.loads(ok.stdout)
    assert set(payload.keys()) == {
        "valid",
        "bundle_epoch",
        "revocation_epoch",
        "agents",
        "error_code",
    }
    assert payload["valid"] is True
    assert payload["error_code"] is None
    assert "research-lead" in payload["agents"]

    # --agent filter
    filtered = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(manifest_path),
        "--agent",
        "research-lead",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert filtered.returncode == 0
    assert list(json.loads(filtered.stdout)["agents"].keys()) == ["research-lead"]

    # Unknown agent fails closed exit 1
    unknown_agent = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(manifest_path),
        "--agent",
        "nonexistent-agent",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert unknown_agent.returncode == 1
    assert json.loads(unknown_agent.stdout)["error_code"] == "SUBAGENT_UNCHARTERED"

    # Tampered policy fails closed with POLICY_SIGNATURE_INVALID
    bad_policy = tmp_path / "tampered_policy.jws"
    p_txt = policy_path.read_text(encoding="utf-8")
    last_char = "A" if p_txt[-1] != "A" else "B"
    bad_policy.write_text(p_txt[:-1] + last_char, encoding="utf-8")
    tampered = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(manifest_path),
        "--policy",
        str(bad_policy),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert tampered.returncode == 1
    tampered_data = json.loads(tampered.stdout)
    assert tampered_data["valid"] is False
    assert tampered_data["error_code"] == "POLICY_SIGNATURE_INVALID"

    # Missing file exits 2
    missing = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(tmp_path / "missing.jws"),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert missing.returncode == 2

    # Expired shadow charter fails with SHADOW_WINDOW_EXPIRED
    shadow_dir = tmp_path / "shadow-tpl"
    shadow_dir.mkdir()
    tpl = get_template_dir("research")
    m_shadow = json.loads((tpl / "manifest.json").read_text(encoding="utf-8"))
    m_shadow["agents"]["research-lead"]["enforcement_mode"] = "shadow"
    m_shadow["agents"]["research-lead"]["shadow_expires_at"] = 1_500_000_000
    (shadow_dir / "manifest.json").write_text(json.dumps(m_shadow), encoding="utf-8")
    (shadow_dir / "policy.cedar").write_text(
        (tpl / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )
    sh_keys = tmp_path / "sh-keys"
    sh_kg = _run_cli(
        "dev-keygen", "--out", str(sh_keys), "--bundle-id", "sh-1", "--sign-dir", str(shadow_dir)
    )
    assert sh_kg.returncode == 0, sh_kg.stderr + sh_kg.stdout
    expired_sh = _run_cli(
        "manifest",
        "verify",
        "--manifest",
        str(sh_keys / "manifest.jws"),
        "--agent",
        "research-lead",
        "--trust-bundle",
        str(sh_keys / "trust_bundle.json"),
        "--json",
    )
    assert expired_sh.returncode == 1
    assert json.loads(expired_sh.stdout)["error_code"] == "SHADOW_WINDOW_EXPIRED"


@pytest.mark.asyncio
async def test_verify_and_explain_ledger_end_to_end(tmp_path: Path) -> None:
    _setup_signed_keys(tmp_path, "research")
    keys_dir = tmp_path / "keys"
    trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
    policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
    workload_pem = (keys_dir / "workload_priv.pem").read_text(encoding="utf-8")
    ledger_pem = (keys_dir / "ledger_verifier_priv.pem").read_text(encoding="utf-8")

    db_a = tmp_path / "ledger_a.db"
    db_b = tmp_path / "ledger_b.db"
    store_a = SqliteCoalescedStore(db_a, synchronous="FULL")
    store_b = SqliteCoalescedStore(db_b, synchronous="FULL")
    await store_a.initialize()
    await store_b.initialize()

    now = 1_700_000_000
    clock_val = [now]

    def clock() -> int:
        return clock_val[0]

    try:
        rt_a = KestRuntime.from_bundle(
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
            coordinator=CoalescedCommitCoordinator(store_a),
            clock=clock,
        )
        rt_b = KestRuntime.from_bundle(
            trust_json,
            manifest_jws,
            policy_jws,
            agent_id="research-writer",
            workload_signer=SignerConfig(
                kid="workload-dev-1", alg="EdDSA", private_pkcs8_pem=workload_pem
            ),
            ledger_signer=SignerConfig(
                kid="ledger-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=ledger_pem,
                issuer_id="kest-dev-local",
            ),
            coordinator=CoalescedCommitCoordinator(store_b),
            clock=clock,
        )
        s_a = rt_a.new_session("sess-cli-m1")
        async with rt_a.guard(s_a, "read_email", {"id": "msg-1"}):
            pass
        clock_val[0] += 1
        async with rt_a.guard(s_a, "read_client_a_memo", {"doc": "deal-1"}):
            pass
        clock_val[0] += 1
        with pytest.raises(KestDeniedError) as exc_info:
            async with rt_a.guard(s_a, "send_email", {"to": "evil@attacker.test"}):
                pass
        assert exc_info.value.code == kest_kernel.DenialCode.LETHAL_TRIFECTA_BLOCK

        # Cross-service handoff to verify bidirectional --witness-ledger
        clock_val[0] += 1
        lineage_jws = await rt_a.handoff_out(
            s_a,
            child_scope_id="child-writer",
            subject_agent_id="research-writer",
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "write_internal_draft", "{}")
        pop_jws = await rt_a.identity_verifier.sign_pop(
            "research-lead", "research-writer", rt_a.ring.current.manifest_digest, req_sha, clock()
        )
        s_b = await rt_b.handoff_in(
            target_aud="research-writer",
            request_sha256=req_sha,
            lineage_jws=lineage_jws,
            pop_jws=pop_jws,
        )
        clock_val[0] += 1
        async with rt_b.guard(s_b, "write_internal_draft", {"note": "ok"}):
            pass
    finally:
        await store_a.close()
        await store_b.close()

    # kest verify --json both directions
    v_ab = _run_cli(
        "verify",
        "--ledger",
        str(db_b),
        "--witness-ledger",
        str(db_a),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert v_ab.returncode == 0, v_ab.stderr + v_ab.stdout
    v_ab_json = json.loads(v_ab.stdout)
    assert v_ab_json["merkle_verified"] is True
    assert len(v_ab_json["witness_checks"]) >= 1
    assert all(w["verified"] for w in v_ab_json["witness_checks"])

    v_rev = _run_cli(
        "verify",
        "--ledger",
        str(db_a),
        "--witness-ledger",
        str(db_b),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert v_rev.returncode == 0, v_rev.stderr + v_rev.stdout
    v_rev_json = json.loads(v_rev.stdout)
    assert v_rev_json["merkle_verified"] is True
    assert len(v_rev_json["witness_checks"]) >= 1

    # kest explain --json schema & causal summary
    exp = _run_cli(
        "explain",
        "--ledger",
        str(db_a),
        "--session-id",
        "sess-cli-m1",
        "--limit",
        "3",
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert exp.returncode == 0, exp.stderr + exp.stdout
    exp_json = json.loads(exp.stdout)
    assert set(exp_json.keys()) == {"session_id", "events", "causal_summary"}
    assert len(exp_json["events"]) == 3
    summary = exp_json["causal_summary"]
    assert summary["first_untrusted_entry_id"] is not None
    assert summary["locked_coi_groups"] == {"clients": "Client_A"}
    assert summary["denied_entry_id"] == exc_info.value.entry_id
    assert summary["denial_code"] == "LETHAL_TRIFECTA_BLOCK"
    assert summary["bundle_epoch_changes"] == []

    # Mutate SQLite metadata column (denial_code mismatch vs signed JWS) -> exit 1
    mutated_b = tmp_path / "mutated_b.db"
    mutated_b.write_bytes(db_b.read_bytes())
    conn = sqlite3.connect(str(mutated_b))
    try:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_update")
        conn.execute(
            "UPDATE ledger_entries SET event_kind = 'TAMPERED' WHERE session_id = 'sess-cli-m1' AND seq = 0"
        )
        conn.commit()
    finally:
        conn.close()
    v_bad_col = _run_cli(
        "verify",
        "--ledger",
        str(mutated_b),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert v_bad_col.returncode == 1
    assert json.loads(v_bad_col.stdout)["merkle_verified"] is False

    # Truncated witness tail in A breaks --ledger A --witness-ledger B (bidirectional!)
    trunc_a = tmp_path / "trunc_a.db"
    trunc_a.write_bytes(db_a.read_bytes())
    conn_a = sqlite3.connect(str(trunc_a))
    try:
        conn_a.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        conn_a.execute(
            "DELETE FROM ledger_entries WHERE seq = (SELECT MAX(seq) FROM ledger_entries WHERE session_id = 'sess-cli-m1')"
        )
        conn_a.commit()
    finally:
        conn_a.close()
    v_trunc = _run_cli(
        "verify",
        "--ledger",
        str(trunc_a),
        "--witness-ledger",
        str(db_b),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert v_trunc.returncode == 1
    v_trunc_json = json.loads(v_trunc.stdout)
    assert v_trunc_json["merkle_verified"] is False
    assert any(not w["verified"] for w in v_trunc_json["witness_checks"])

    # Invalid --limit exits 2
    bad_limit = _run_cli(
        "explain",
        "--ledger",
        str(db_a),
        "--session-id",
        "sess-cli-m1",
        "--limit",
        "0",
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert bad_limit.returncode == 2


def test_skills_install_and_validate_skills(tmp_path: Path) -> None:
    harness_dirs = {
        "antigravity": ".agents/skills",
        "codex": ".codex/skills",
        "claude": ".claude/skills",
        "cursor": ".cursor/skills",
    }
    for harness, rel_dir in harness_dirs.items():
        dest = tmp_path / f"repo-{harness}"
        dest.mkdir()
        res = _run_cli("skills", "install", "--harness", harness, "--dest", str(dest))
        assert res.returncode == 0, res.stderr + res.stdout
        target_root = dest / rel_dir
        skill_md = target_root / "kest-ledger-analyze" / "SKILL.md"
        assert skill_md.is_file()
        assert not skill_md.is_symlink()
        checksum_file = target_root / "skills-checksums.sha256"
        assert checksum_file.is_file()
        lines = [line for line in checksum_file.read_text(encoding="utf-8").splitlines() if line]
        assert len(lines) >= 1
        digest, rel_file = lines[0].split("  ", 1)
        actual = hashlib.sha256((target_root / rel_file).read_bytes()).hexdigest()
        assert digest == actual

        # Reinstall without --force exits 2
        dup = _run_cli("skills", "install", "--harness", harness, "--dest", str(dest))
        assert dup.returncode == 2

        # With --force exits 0
        forced = _run_cli("skills", "install", "--harness", harness, "--dest", str(dest), "--force")
        assert forced.returncode == 0

    # validate_skills.py positive on shipped skills/ + negative cases
    validator = Path(__file__).resolve().parents[1] / "scripts" / "validate_skills.py"
    good = subprocess.run(
        [sys.executable, str(validator)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert good.returncode == 0, good.stderr + good.stdout

    # Negative: name mismatch
    bad_root = tmp_path / "bad-skills"
    s1 = bad_root / "wrong-name"
    s1.mkdir(parents=True)
    (s1 / "SKILL.md").write_text(
        "---\nname: different-name\ndescription: bad\n---\n# Bad\n",
        encoding="utf-8",
    )
    r_bad = subprocess.run(
        [sys.executable, str(validator), "--skills-dir", str(bad_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_bad.returncode == 1

    # Negative: .sh script forbidden
    sh_root = tmp_path / "sh-skills"
    s2 = sh_root / "sh-skill"
    s2.mkdir(parents=True)
    (s2 / "SKILL.md").write_text(
        "---\nname: sh-skill\ndescription: bad script\n---\n# Bad\n",
        encoding="utf-8",
    )
    (s2 / "run.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    r_sh = subprocess.run(
        [sys.executable, str(validator), "--skills-dir", str(sh_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_sh.returncode == 1

    # Negative: absolute path link & top-level internal: true rejected by validate_skills.py
    abs_root = tmp_path / "abs-skills"
    s3 = abs_root / "abs-link-skill"
    s3.mkdir(parents=True)
    (s3 / "SKILL.md").write_text(
        "---\nname: abs-link-skill\ndescription: bad link\ninternal: true\n---\n[bad](/etc/passwd)\n",
        encoding="utf-8",
    )
    r_abs = subprocess.run(
        [sys.executable, str(validator), "--skills-dir", str(abs_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_abs.returncode == 1
    assert "internal=true" in r_abs.stderr
    assert "outside skill directory" in r_abs.stderr

    # Warn between 12 KB target and 24 KB hard cap, fail above 24 KB hard cap
    warn_root = tmp_path / "warn-skills"
    s_warn = warn_root / "warn-size-skill"
    s_warn.mkdir(parents=True)
    (s_warn / "SKILL.md").write_text(
        "---\nname: warn-size-skill\ndescription: soft target warning\n---\n"
        + ("x" * 14_000)
        + "\n",
        encoding="utf-8",
    )
    r_warn = subprocess.run(
        [sys.executable, str(validator), "--skills-dir", str(warn_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_warn.returncode == 0, r_warn.stderr + r_warn.stdout
    assert "WARNING:" in r_warn.stderr

    fail_root = tmp_path / "fail-skills"
    s_fail = fail_root / "oversize-skill"
    s_fail.mkdir(parents=True)
    (s_fail / "SKILL.md").write_text(
        "---\nname: oversize-skill\ndescription: over hard cap\n---\n" + ("x" * 25_000) + "\n",
        encoding="utf-8",
    )
    r_fail = subprocess.run(
        [sys.executable, str(validator), "--skills-dir", str(fail_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_fail.returncode == 1
    assert "ERROR:" in r_fail.stderr
    assert "hard cap" in r_fail.stderr

    # Verify unrelated pre-existing files in target_root are excluded from skills-checksums.sha256
    clean_repo = tmp_path / "repo-neighbor"
    neighbor_dir = clean_repo / ".claude" / "skills" / "custom-user-skill"
    neighbor_dir.mkdir(parents=True)
    (neighbor_dir / "README.md").write_text("unrelated user file\n", encoding="utf-8")
    inst_res = _run_cli("skills", "install", "--harness", "claude", "--dest", str(clean_repo))
    assert inst_res.returncode == 0, inst_res.stderr + inst_res.stdout
    ck_text = (clean_repo / ".claude" / "skills" / "skills-checksums.sha256").read_text("utf-8")
    assert "custom-user-skill" not in ck_text
    assert "kest-ledger-analyze/SKILL.md" in ck_text


def test_skills_install_blocks_intermediate_symlink_component(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo-sym"
    (repo / ".claude").mkdir(parents=True)
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == ".claude" and self.parent == repo:
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    with pytest.raises(DevtoolsUsageError, match="Symlink forbidden"):
        install_skills(harness="claude", dest_root=repo)


def test_starter_template_fixtures_evaluate_cleanly(tmp_path: Path) -> None:
    expected_codes = {
        "research-allow-public-read": None,
        "research-deny-lethal-trifecta": kest_kernel.DenialCode.LETHAL_TRIFECTA_BLOCK,
        "research-deny-chinese-wall": kest_kernel.DenialCode.CHINESE_WALL_CONFLICT,
        "research-deny-unchartered-subagent": kest_kernel.DenialCode.SUBAGENT_UNCHARTERED,
        "secops-allow-internal-logs": None,
        "secops-deny-confused-deputy-iam": kest_kernel.DenialCode.CONFUSED_DEPUTY_BLOCK,
        "secops-deny-unchartered-subagent": kest_kernel.DenialCode.SUBAGENT_UNCHARTERED,
    }
    now_utc = 1_700_000_000
    for tpl_name in ("research", "devsecops"):
        tpl_dir = get_template_dir(tpl_name)
        keys_dir = tmp_path / f"tpl-{tpl_name}"
        kg = _run_cli(
            "dev-keygen",
            "--out",
            str(keys_dir),
            "--bundle-id",
            f"fx-{tpl_name}",
            "--sign-dir",
            str(tpl_dir),
        )
        assert kg.returncode == 0, kg.stderr + kg.stdout
        trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
        manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
        policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
        bundle = kest_kernel.CompiledBundle.from_bundles(
            trust_json, manifest_jws, policy_jws, now_utc
        )

        raw_fixtures = (tpl_dir / "fixtures.json").read_text(encoding="utf-8")
        hydrated = raw_fixtures.replace("__MANIFEST_DIGEST__", bundle.manifest_digest).replace(
            "__POLICY_DIGEST__", bundle.policy_digest
        )
        fixtures: list[dict[str, Any]] = json.loads(hydrated)
        assert len(fixtures) >= 2
        for fx in fixtures:
            effect = bundle.evaluate(
                now_utc,
                json.dumps(fx["session_snapshot"]),
                json.dumps(fx["event"]),
                json.dumps(fx["raw_proofs"]),
            )
            fx_id = str(fx["fixture_id"])
            assert effect.decision == fx["expected_decision"], f"{fx_id}: {effect.denial_code}"
            assert effect.denial_code == expected_codes[fx_id], fx_id


@pytest.mark.asyncio
async def test_explain_post_response_deny_epoch_changes_and_verify_hardening(
    tmp_path: Path,
) -> None:
    _setup_signed_keys(tmp_path, "research")
    keys_dir = tmp_path / "keys"
    trust_path = keys_dir / "trust_bundle.json"
    trust_json = trust_path.read_text(encoding="utf-8")
    manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
    policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
    workload_pem = (keys_dir / "workload_priv.pem").read_text(encoding="utf-8")
    ledger_pem = (keys_dir / "ledger_verifier_priv.pem").read_text(encoding="utf-8")

    db_a = tmp_path / "repro_a.db"
    db_b = tmp_path / "repro_b.db"
    store_a = SqliteCoalescedStore(db_a, synchronous="FULL")
    store_b = SqliteCoalescedStore(db_b, synchronous="FULL")
    await store_a.initialize()
    await store_b.initialize()

    clock_val = [1_700_000_000]

    def clock() -> int:
        return clock_val[0]

    try:
        rt_a = KestRuntime.from_bundle(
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
            coordinator=CoalescedCommitCoordinator(store_a),
            clock=clock,
        )
        rt_b = KestRuntime.from_bundle(
            trust_json,
            manifest_jws,
            policy_jws,
            agent_id="research-writer",
            workload_signer=SignerConfig(
                kid="workload-dev-1", alg="EdDSA", private_pkcs8_pem=workload_pem
            ),
            ledger_signer=SignerConfig(
                kid="ledger-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=ledger_pem,
                issuer_id="kest-dev-local",
            ),
            coordinator=CoalescedCommitCoordinator(store_b),
            clock=clock,
        )

        # Carbon M#1 Repro: Non-two-phase post-response RESPONSE_SIZE_EXCEEDED -> read_email
        sess = rt_a.new_session("sess-repro-m1")
        with pytest.raises(KestDeniedError) as exc_sz:
            async with rt_a.guard(sess, "read_public_feed", {"q": "big"}) as permit:
                await permit.inspect_response(b"X" * (2 * 1024 * 1024))
        assert exc_sz.value.code == kest_kernel.DenialCode.RESPONSE_SIZE_EXCEEDED

        clock_val[0] += 1
        async with rt_a.guard(sess, "read_email", {"id": "e1"}) as permit_email:
            email_intent_id = permit_email.entry_id

        # Carbon Round-2 M-1 Repro: pre-call DENY while same (scope_id, tool_id) intent open
        s_nested = rt_a.new_session("sess-nested-precall-deny")
        async with rt_a.guard(s_nested, "crm_search", {"account_id": "client_a_001"}) as p_outer:
            clock_val[0] += 1
            with pytest.raises(KestDeniedError) as exc_coi:
                async with rt_a.guard(s_nested, "crm_search", {"account_id": "client_b_001"}):
                    pass
            assert exc_coi.value.code == kest_kernel.DenialCode.CHINESE_WALL_CONFLICT
            await p_outer.inspect_response(b'{"records":[{"account_id":"client_a_001"}]}')
        clock_val[0] += 1
        async with rt_a.guard(s_nested, "read_email", {"id": "e-nested"}) as p_nested_email:
            nested_email_intent_id = p_nested_email.entry_id

        # Cross-service handoff into db_b for witness tampering checks
        clock_val[0] += 1
        lineage = await rt_a.handoff_out(
            sess,
            child_scope_id="child-w2",
            subject_agent_id="research-writer",
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "write_internal_draft", "{}")
        pop = await rt_a.identity_verifier.sign_pop(
            "research-lead",
            "research-writer",
            rt_a.ring.current.manifest_digest,
            req_sha,
            clock(),
        )
        s_b = await rt_b.handoff_in(
            target_aud="research-writer",
            request_sha256=req_sha,
            lineage_jws=lineage,
            pop_jws=pop,
        )
        clock_val[0] += 1
        async with rt_b.guard(s_b, "write_internal_draft", {"note": "x"}):
            pass
    finally:
        await store_a.close()
        await store_b.close()

    # Check explain: first_untrusted_entry_id MUST be email_intent_id!
    exp = _run_cli(
        "explain",
        "--ledger",
        str(db_a),
        "--session-id",
        "sess-repro-m1",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert exp.returncode == 0, exp.stderr + exp.stdout
    exp_data = json.loads(exp.stdout)
    assert exp_data["causal_summary"]["first_untrusted_entry_id"] == email_intent_id
    assert exp_data["causal_summary"]["bundle_epoch_changes"] == []

    exp_nested = _run_cli(
        "explain",
        "--ledger",
        str(db_a),
        "--session-id",
        "sess-nested-precall-deny",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert exp_nested.returncode == 0, exp_nested.stderr + exp_nested.stdout
    assert (
        json.loads(exp_nested.stdout)["causal_summary"]["first_untrusted_entry_id"]
        == nested_email_intent_id
    )

    # Verify non-empty bundle_epoch_changes across valid epoch 1 -> epoch 2 ledger entries
    epoch_db = tmp_path / "epoch_mix.db"
    epoch_store = SqliteCoalescedStore(epoch_db, synchronous="FULL")
    await epoch_store.initialize()
    await epoch_store.close()
    e1_payload = {
        "schema_version": "2.0",
        "kid": "ledger-dev-1",
        "issuer_id": "kest-dev-local",
        "entry_id": "ep-0",
        "parent_hashes": [],
        "session_id": "sess-ep-mix",
        "scope_id": "root",
        "seq": 0,
        "event_kind": "OUTCOME",
        "action_kind": "ToolCall",
        "denial_code": None,
        "tool_id": "read_public_feed",
        "zone_id": None,
        "bundle_epoch": 1,
        "manifest_digest": "a" * 64,
        "enforcement_mode": "enforce",
        "matched_cedar_rule_ids": ["org:allow-safe-reads-and-internal"],
        "payload_sha256": "b" * 64,
        "approval_jti": None,
        "approver_kid": None,
        "witnessed_peer": None,
        "created_at_utc": 1_700_000_000,
    }
    e1_jws = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws", "ledger-dev-1", "EdDSA", ledger_pem, json.dumps(e1_payload)
    )
    e1_sha = hashlib.sha256(e1_jws.encode("utf-8")).hexdigest()
    e2_payload = dict(
        e1_payload,
        entry_id="ep-1",
        parent_hashes=[e1_sha],
        seq=1,
        bundle_epoch=2,
        created_at_utc=1_700_000_005,
    )
    e2_jws = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws", "ledger-dev-1", "EdDSA", ledger_pem, json.dumps(e2_payload)
    )
    e2_sha = hashlib.sha256(e2_jws.encode("utf-8")).hexdigest()
    conn_ep = sqlite3.connect(str(epoch_db))
    try:
        for seq_i, eid, ph, esha, jws_s, ts in (
            (0, "ep-0", [], e1_sha, e1_jws, 1_700_000_000),
            (1, "ep-1", [e1_sha], e2_sha, e2_jws, 1_700_000_005),
        ):
            conn_ep.execute(
                "INSERT INTO ledger_entries "
                "(entry_id, session_id, seq, parent_hashes_json, event_kind, denial_code, "
                "entry_sha256, jws_compact, created_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (eid, "sess-ep-mix", seq_i, json.dumps(ph), "OUTCOME", None, esha, jws_s, ts),
            )
        conn_ep.commit()
    finally:
        conn_ep.close()

    exp_ep = _run_cli(
        "explain",
        "--ledger",
        str(epoch_db),
        "--session-id",
        "sess-ep-mix",
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert exp_ep.returncode == 0, exp_ep.stderr + exp_ep.stdout
    ep_changes = json.loads(exp_ep.stdout)["causal_summary"]["bundle_epoch_changes"]
    assert ep_changes == [{"seq": 1, "from_epoch": 1, "to_epoch": 2}]

    # Forged witness signature with matching entry_sha256 NEVER emits {"verified": True} in witness_checks
    forged_b = tmp_path / "forged_b.db"
    forged_b.write_bytes(db_b.read_bytes())
    conn_fb = sqlite3.connect(str(forged_b))
    try:
        conn_fb.execute("DROP TRIGGER IF EXISTS ledger_entries_no_update")
        row_b = conn_fb.execute(
            "SELECT entry_id, jws_compact FROM ledger_entries WHERE session_id = 'sess-repro-m1' AND seq = 0"
        ).fetchone()
        assert row_b is not None
        b_eid, b_jws = str(row_b[0]), str(row_b[1])
        hdr, pay, sig = b_jws.split(".")
        bad_sig = ("A" if sig[0] != "A" else "B") + sig[1:]
        bad_jws = f"{hdr}.{pay}.{bad_sig}"
        bad_sha = hashlib.sha256(bad_jws.encode("utf-8")).hexdigest()
        conn_fb.execute(
            "UPDATE ledger_entries SET jws_compact = ?, entry_sha256 = ? WHERE entry_id = ?",
            (bad_jws, bad_sha, b_eid),
        )
        conn_fb.commit()
    finally:
        conn_fb.close()

    v_forged = _run_cli(
        "verify",
        "--ledger",
        str(db_a),
        "--witness-ledger",
        str(forged_b),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert v_forged.returncode == 1
    vf_data = json.loads(v_forged.stdout)
    assert vf_data["merkle_verified"] is False
    assert not any(w.get("verified") is True for w in vf_data["witness_checks"])

    # Deleting seq=0 in witness DB breaks witness DAG check cleanly (exit 1)
    gap_b = tmp_path / "gap_b.db"
    gap_b.write_bytes(db_b.read_bytes())
    conn_gb = sqlite3.connect(str(gap_b))
    try:
        conn_gb.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        conn_gb.execute("DELETE FROM ledger_entries WHERE session_id = 'sess-repro-m1' AND seq = 0")
        conn_gb.commit()
    finally:
        conn_gb.close()

    v_gap = _run_cli(
        "verify",
        "--ledger",
        str(db_a),
        "--witness-ledger",
        str(gap_b),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert v_gap.returncode == 1
    assert json.loads(v_gap.stdout)["merkle_verified"] is False

    # Corrupt non-integer seq in SQLite exits 2 cleanly without uncaught traceback
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(db_a.read_bytes())
    conn_c = sqlite3.connect(str(corrupt_db))
    try:
        conn_c.execute("DROP TRIGGER IF EXISTS ledger_entries_no_update")
        conn_c.execute(
            "UPDATE ledger_entries SET seq = 'bad-seq' WHERE session_id = 'sess-repro-m1' AND seq = 0"
        )
        conn_c.commit()
    finally:
        conn_c.close()

    v_corrupt = _run_cli(
        "verify",
        "--ledger",
        str(corrupt_db),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert v_corrupt.returncode == 2


def test_db_schema_and_verify_explain_cross_mode_validation(tmp_path: Path) -> None:
    trust_path = tmp_path / "trust.json"
    trust_path.write_text("{}", encoding="utf-8")
    dummy_jsonl = tmp_path / "ledger.jsonl"
    dummy_jsonl.write_text("", encoding="utf-8")

    # kest db schema --backend postgres (default & --partitioned)
    r_plain = _run_cli("db", "schema", "--backend", "postgres")
    assert r_plain.returncode == 0, r_plain.stderr
    sql_plain = r_plain.stdout
    assert "CREATE SCHEMA IF NOT EXISTS kest;" in sql_plain
    assert "kest_schema_version" in sql_plain
    assert "tx_id" not in sql_plain and "xid8" not in sql_plain
    assert "SET search_path" not in sql_plain
    assert "app.kest_agent_id" not in sql_plain
    assert "PRIMARY KEY (created_at_utc, entry_id)" in sql_plain
    for idx_name in (
        "idx_session_state_agent_expires",
        "idx_unpersisted_handoff_agent_expires",
        "idx_consumed_jtis_agent_session_expires",
        "idx_consumed_jtis_agent_expires",
        "idx_inflight_intents_agent_session",
        "idx_session_tombstones_agent_expires",
        "idx_ledger_entries_agent_session_seq",
        "idx_ledger_entries_session_entry",
    ):
        assert idx_name in sql_plain
    assert (
        "REVOKE UPDATE, DELETE, TRUNCATE ON kest.ledger_entries FROM kest_runtime_role;"
        in sql_plain
    )
    assert sql_plain.count("CREATE POLICY kest_agent_isolation_") == 8

    r_part = _run_cli(
        "db", "schema", "--backend", "postgres", "--schema", "audit_pg", "--partitioned"
    )
    assert r_part.returncode == 0, r_part.stderr
    assert "PARTITION BY RANGE (created_at_utc)" in r_part.stdout
    assert "audit_pg.ledger_entries_default" in r_part.stdout

    # Reject sqlite backend and invalid schema name
    assert _run_cli("db", "schema", "--backend", "sqlite").returncode == 2
    assert (
        _run_cli("db", "schema", "--backend", "postgres", "--schema", "BadSchema").returncode == 2
    )

    # 0-of-3 and >1-of-3 primary source rejection on verify & explain
    assert _run_cli("verify", "--trust-bundle", str(trust_path)).returncode == 2
    assert (
        _run_cli(
            "verify",
            "--ledger",
            str(dummy_jsonl),
            "--jsonl",
            str(dummy_jsonl),
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )
    assert (
        _run_cli("explain", "--session-id", "s1", "--trust-bundle", str(trust_path)).returncode == 2
    )
    assert (
        _run_cli(
            "explain",
            "--ledger",
            str(dummy_jsonl),
            "--pg-dsn-env",
            "VALID_ENV",
            "--session-id",
            "s1",
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )

    # --pg-dsn-env regex rejection (no raw DSN passwords on argv!)
    r_bad_env = _run_cli(
        "verify",
        "--pg-dsn-env",
        "postgresql://user:secret@host/db",
        "--trust-bundle",
        str(trust_path),
    )
    assert r_bad_env.returncode == 2

    # Cross-mode flag rejections
    assert (
        _run_cli(
            "verify",
            "--ledger",
            str(dummy_jsonl),
            "--schema",
            "kest",
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )
    assert (
        _run_cli(
            "verify",
            "--jsonl",
            str(dummy_jsonl),
            "--unpersisted-heads-jsonl",
            str(dummy_jsonl),
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )
    assert (
        _run_cli(
            "verify",
            "--jsonl",
            str(dummy_jsonl),
            "--witness-schema",
            "kest",
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )
    assert (
        _run_cli(
            "explain",
            "--jsonl",
            str(dummy_jsonl),
            "--schema",
            "kest",
            "--session-id",
            "s1",
            "--trust-bundle",
            str(trust_path),
        ).returncode
        == 2
    )
