from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import kest_kernel
from kest_devtools.keygen import (
    CANONICAL_CEDAR_SCHEMA_SHA256,
    MANIFEST_DEV_KID,
    POLICY_DEV_KID,
)
from kest_devtools.verify import decode_jws_claims_unverified


def _run_kest(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(cwd) if cwd is not None else None,
    )


def _parse_json(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    return dict(json.loads(proc.stdout))


def _sign_candidate_bundle(
    *,
    base_dir: Path,
    cand_dir: Path,
    manifest_obj: dict[str, Any],
    policy_text: str,
    bundle_epoch: int,
    revocation_epoch: int = 1,
) -> None:
    trust_bundle = json.loads((base_dir / "trust_bundle.json").read_text(encoding="utf-8"))
    not_after = int(trust_bundle["manifest_signers"][0]["not_after"])
    base_claims = decode_jws_claims_unverified(
        (base_dir / "manifest.jws").read_text(encoding="utf-8")
    )
    assert base_claims is not None
    identities = next(iter(base_claims["agents"].values()))["identities"]

    manifest_obj["bundle_epoch"] = bundle_epoch
    manifest_obj["revocation_epoch"] = revocation_epoch
    manifest_obj["exp"] = not_after
    for charter in manifest_obj["agents"].values():
        charter["identities"] = identities

    cand_dir.mkdir(parents=True, exist_ok=True)
    (cand_dir / "manifest.jws").write_text(
        kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws",
            MANIFEST_DEV_KID,
            "EdDSA",
            (base_dir / "manifest_signer_priv.pem").read_text(encoding="utf-8"),
            json.dumps(manifest_obj),
        ),
        encoding="utf-8",
    )
    (cand_dir / "policy.jws").write_text(
        kest_kernel.sign_jws_jcs(
            "application/kest-policy+jws",
            POLICY_DEV_KID,
            "EdDSA",
            (base_dir / "policy_signer_priv.pem").read_text(encoding="utf-8"),
            json.dumps(
                {
                    "schema_version": "2.0",
                    "bundle_epoch": bundle_epoch,
                    "revocation_epoch": revocation_epoch,
                    "exp": not_after,
                    "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
                    "cedar_policies": policy_text,
                }
            ),
        ),
        encoding="utf-8",
    )


def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "devsecops"
    )
    fixtures_path = tpl_dir / "fixtures.json"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # 1. Generate local EdDSA dev keys and sign base manifest + policy
        base_dir = tmp_path / "base"
        keygen = _run_kest(
            "dev-keygen",
            "--out",
            str(base_dir),
            "--bundle-id",
            "ci-audit-demo",
            "--sign-dir",
            str(tpl_dir),
        )
        assert keygen.returncode == 0, keygen.stderr

        trust_bundle = base_dir / "trust_bundle.json"
        base_manifest = base_dir / "manifest.jws"
        base_policy = base_dir / "policy.jws"

        verify = _run_kest(
            "manifest",
            "verify",
            "--manifest",
            str(base_manifest),
            "--policy",
            str(base_policy),
            "--trust-bundle",
            str(trust_bundle),
            "--json",
        )
        assert verify.returncode == 0, verify.stdout + verify.stderr
        assert _parse_json(verify)["valid"] is True

        # 2a. `kest policy check`: identical base vs candidate passes cleanly
        ok_diff = tmp_path / "policy-diff-ok.json"
        check_ok = _run_kest(
            "policy",
            "check",
            "--base",
            str(base_dir),
            "--candidate",
            str(base_dir),
            "--fixtures",
            str(fixtures_path),
            "--trust-bundle",
            str(trust_bundle),
            "--out",
            str(ok_diff),
            "--json",
        )
        assert check_ok.returncode == 0, check_ok.stdout + check_ok.stderr
        ok_payload = _parse_json(check_ok)
        assert all(not fx["regressed"] for fx in ok_payload["fixture_results"])

        # 2b. `kest policy check`: regressed + widened candidate fails CI (exit 1)
        bad_policy_text = (tpl_dir / "policy.cedar").read_text(encoding="utf-8")
        # Drop the untrusted_input guard (reported in widened_cedar_rules) and remove
        # safe-reads rule (regresses the secops-allow-internal-logs golden fixture).
        bad_policy_text = bad_policy_text.replace(
            '  resource.egress_class != "none" &&\n'
            '  !context.session.taints.contains("untrusted_input")',
            '  resource.egress_class != "none"',
        )
        bad_policy_text = bad_policy_text.replace(
            '@id("org:allow-safe-reads-and-internal")\n'
            "permit(\n"
            "  principal,\n"
            '  action == Kest::Action::"ToolCall",\n'
            "  resource\n"
            ") when {\n"
            '  resource.egress_class == "none" &&\n'
            '  resource.mutation_class == "none"\n'
            "};\n",
            "",
        )
        cand_manifest_obj = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
        cand_dir = tmp_path / "candidate"
        _sign_candidate_bundle(
            base_dir=base_dir,
            cand_dir=cand_dir,
            manifest_obj=cand_manifest_obj,
            policy_text=bad_policy_text,
            bundle_epoch=2,
        )

        bad_diff = tmp_path / "policy-diff-bad.json"
        check_bad = _run_kest(
            "policy",
            "check",
            "--base",
            str(base_dir),
            "--candidate",
            str(cand_dir),
            "--fixtures",
            str(fixtures_path),
            "--trust-bundle",
            str(trust_bundle),
            "--out",
            str(bad_diff),
            "--json",
        )
        assert check_bad.returncode == 1, check_bad.stdout + check_bad.stderr
        bad_payload = _parse_json(check_bad)
        assert bad_payload["widened_cedar_rules"]
        assert any(fx["regressed"] for fx in bad_payload["fixture_results"])

        # 3a. `kest audit static`: clean guarded app passes
        clean_app = tmp_path / "clean_app"
        clean_app.mkdir()
        (clean_app / "agent.py").write_text(
            "from kest import KestRuntime, KestSession\n\n"
            "async def read_logs(runtime: KestRuntime, session: KestSession) -> str:\n"
            '    async with runtime.guard(session, "read_logs", {"service": "auth"}):\n'
            '        return "ok"\n',
            encoding="utf-8",
        )
        static_ok = _run_kest(
            "audit",
            "static",
            "--target",
            str(clean_app),
            "--manifest",
            str(base_manifest),
            "--policy",
            str(base_policy),
            "--trust-bundle",
            str(trust_bundle),
            "--inventory",
            str(tmp_path / "inv-ok.json"),
            "--json",
        )
        assert static_ok.returncode == 0, static_ok.stdout + static_ok.stderr

        # 3b. `kest audit static`: raw requests egress + swallowed exception fails CI
        bad_app = tmp_path / "bad_app"
        bad_app.mkdir()
        (bad_app / "agent.py").write_text(
            "import requests\n\n"
            "def fetch_unsafe(url: str) -> str:\n"
            "    try:\n"
            "        return requests.get(url, timeout=5).text\n"
            "    except Exception:\n"
            "        pass\n"
            '    return ""\n',
            encoding="utf-8",
        )
        static_bad = _run_kest(
            "audit",
            "static",
            "--target",
            str(bad_app),
            "--manifest",
            str(base_manifest),
            "--policy",
            str(base_policy),
            "--trust-bundle",
            str(trust_bundle),
            "--inventory",
            str(tmp_path / "inv-bad.json"),
            "--json",
        )
        assert static_bad.returncode != 0, static_bad.stdout + static_bad.stderr
        static_report = _parse_json(static_bad)
        assert static_report["findings"] and static_report["fail_open_excepts"]

        # 4a. `kest audit runtime`: clean test passes
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        clean_test = tests_dir / "test_clean.py"
        clean_test.write_text("def test_ok() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")
        rt_ok = _run_kest("audit", "runtime", str(clean_test), "-q")
        assert rt_ok.returncode == 0, rt_ok.stdout + rt_ok.stderr

        # 4b. `kest audit runtime`: unpermitted subprocess bypass is trapped by runtime tripwire
        bypass_test = tests_dir / "test_bypass.py"
        bypass_test.write_text(
            "import subprocess, sys\n\n"
            "def test_unpermitted_subprocess() -> None:\n"
            '    subprocess.run([sys.executable, "-c", "pass"], check=True)\n',
            encoding="utf-8",
        )
        rt_bad = _run_kest("audit", "runtime", str(bypass_test), "-q")
        assert rt_bad.returncode != 0, rt_bad.stdout + rt_bad.stderr
        assert "EXECUTION_PERMIT_MISSING" in (rt_bad.stdout + rt_bad.stderr)

        # 5. `kest skills install`: installs all 3 bundled skills + SHA-256 checksums
        skills_dest = tmp_path / "skills-out"
        skills_dest.mkdir()
        skills_proc = _run_kest(
            "skills",
            "install",
            "--harness",
            "antigravity",
            "--dest",
            str(skills_dest),
        )
        assert skills_proc.returncode == 0, skills_proc.stdout + skills_proc.stderr
        installed_files = {p.name for p in skills_dest.rglob("*")}
        assert "skills-checksums.sha256" in installed_files
        for skill in ("kest-app-integrate", "kest-ledger-analyze", "kest-policy-draft"):
            assert any(p.is_dir() and p.name == skill for p in skills_dest.rglob("*"))

    print("CI policy check, static/runtime audits, and skills install example passed cleanly.")


if __name__ == "__main__":
    main()
