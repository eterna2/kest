from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import kest_kernel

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
CANONICAL_CEDAR_SCHEMA_SHA256 = hashlib.sha256(
    CANONICAL_CEDAR_SCHEMA.replace("\r\n", "\n").encode("utf-8")
).hexdigest()

LEDGER_DEV_ISSUER_ID = "kest-dev-local"
LEDGER_DEV_KID = "ledger-dev-1"
MANIFEST_DEV_KID = "manifest-dev-1"
POLICY_DEV_KID = "policy-dev-1"
APPROVAL_DEV_KID = "approval-dev-1"
WORKLOAD_DEV_KID = "workload-dev-1"


class DevtoolsUsageError(Exception):
    """Raised on CLI usage, I/O, or invalid argument failures (exit code 2)."""


def _generate_pair() -> tuple[str, dict[str, Any]]:
    priv_pem, pub_json = kest_kernel.generate_keypair("EdDSA")
    return priv_pem, dict(json.loads(pub_json))


def _load_json_dict(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise DevtoolsUsageError(f"Missing {label}: {path}")
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DevtoolsUsageError(f"Invalid {label} at {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise DevtoolsUsageError(f"{label} at {path} must be a JSON object")
    return loaded


def sign_bundle_directory(
    *,
    template_dir: Path,
    out_dir: Path,
    trust_bundle_json: str,
    manifest_priv_pem: str,
    policy_priv_pem: str,
    workload_pub_jwk: dict[str, Any],
    not_after: int,
    now_utc: int,
) -> tuple[Path, Path]:
    """Read ONLY manifest.json and policy.cedar from template_dir, sign them into out_dir."""
    if not template_dir.is_dir():
        raise DevtoolsUsageError(f"Sign directory not found: {template_dir}")
    manifest_src = _load_json_dict(template_dir / "manifest.json", "manifest.json")
    policy_path = template_dir / "policy.cedar"
    if not policy_path.is_file():
        raise DevtoolsUsageError(f"Missing policy.cedar: {policy_path}")
    try:
        policy_cedar = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed reading {policy_path}: {exc}") from exc

    manifest = copy.deepcopy(manifest_src)
    agents = manifest.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise DevtoolsUsageError("manifest.json must contain a non-empty 'agents' map")

    for agent_id, charter in agents.items():
        if not isinstance(charter, dict):
            raise DevtoolsUsageError(f"Agent charter '{agent_id}' must be a JSON object")
        identities = charter.get("identities")
        if not isinstance(identities, list) or len(identities) == 0:
            charter["identities"] = [
                {
                    "kid": WORKLOAD_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": workload_pub_jwk,
                    "not_after": not_after,
                }
            ]

    try:
        bundle_epoch = int(manifest["bundle_epoch"])
        revocation_epoch = int(manifest["revocation_epoch"])
        exp = int(manifest["exp"])
    except (KeyError, TypeError, ValueError) as exc:
        raise DevtoolsUsageError(
            f"manifest.json missing integer bundle_epoch/revocation_epoch/exp: {exc}"
        ) from exc

    manifest_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws",
        MANIFEST_DEV_KID,
        "EdDSA",
        manifest_priv_pem,
        json.dumps(manifest),
    )
    policy_payload = {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": exp,
        "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
        "cedar_policies": policy_cedar,
    }
    policy_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws",
        POLICY_DEV_KID,
        "EdDSA",
        policy_priv_pem,
        json.dumps(policy_payload),
    )

    try:
        kest_kernel.CompiledBundle.from_bundles(
            trust_bundle_json, manifest_jws, policy_jws, now_utc
        )
    except ValueError as exc:
        raise DevtoolsUsageError(f"Signed template failed bundle validation: {exc}") from exc

    manifest_out = out_dir / "manifest.jws"
    policy_out = out_dir / "policy.jws"
    manifest_out.write_text(manifest_jws, encoding="utf-8")
    policy_out.write_text(policy_jws, encoding="utf-8")
    return manifest_out, policy_out


def run_dev_keygen(
    *,
    out_dir: Path,
    bundle_id: str = "dev-local",
    sign_dir: Path | None = None,
    now_utc: int | None = None,
) -> dict[str, Any]:
    """Generate local EdDSA development keys, TrustBundle JSON, and optionally sign templates."""
    if not bundle_id.strip():
        raise DevtoolsUsageError("--bundle-id must be non-empty")

    now = int(time.time()) if now_utc is None else int(now_utc)
    not_after = now + 365 * 86_400

    workload_priv, workload_pub = _generate_pair()
    manifest_priv, manifest_pub = _generate_pair()
    policy_priv, policy_pub = _generate_pair()
    approval_priv, approval_pub = _generate_pair()
    ledger_priv, ledger_pub = _generate_pair()

    trust_bundle = {
        "schema_version": "2.0",
        "bundle_id": bundle_id,
        "manifest_signers": [
            {"kid": MANIFEST_DEV_KID, "alg": "EdDSA", "jwk": manifest_pub, "not_after": not_after}
        ],
        "policy_signers": [
            {"kid": POLICY_DEV_KID, "alg": "EdDSA", "jwk": policy_pub, "not_after": not_after}
        ],
        "approval_signers": [
            {"kid": APPROVAL_DEV_KID, "alg": "EdDSA", "jwk": approval_pub, "not_after": not_after}
        ],
        "ledger_verifiers": [
            {
                "kid": LEDGER_DEV_KID,
                "issuer_id": LEDGER_DEV_ISSUER_ID,
                "alg": "EdDSA",
                "jwk": ledger_pub,
                "not_after": not_after,
            }
        ],
    }
    trust_bundle_json = json.dumps(trust_bundle, indent=2)

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed creating output directory {out_dir}: {exc}") from exc

    key_files: dict[str, tuple[str, str]] = {
        "workload": ("workload_priv.pem", workload_priv),
        "manifest_signer": ("manifest_signer_priv.pem", manifest_priv),
        "policy_signer": ("policy_signer_priv.pem", policy_priv),
        "approval_signer": ("approval_signer_priv.pem", approval_priv),
        "ledger_verifier": ("ledger_verifier_priv.pem", ledger_priv),
    }

    trust_path = out_dir / "trust_bundle.json"
    signed_outputs: dict[str, str] | None = None
    if sign_dir is not None:
        manifest_out, policy_out = sign_bundle_directory(
            template_dir=sign_dir,
            out_dir=out_dir,
            trust_bundle_json=trust_bundle_json,
            manifest_priv_pem=manifest_priv,
            policy_priv_pem=policy_priv,
            workload_pub_jwk=workload_pub,
            not_after=not_after,
            now_utc=now,
        )
        signed_outputs = {
            "manifest_jws": str(manifest_out),
            "policy_jws": str(policy_out),
        }

    try:
        trust_path.write_text(trust_bundle_json, encoding="utf-8")
        written_keys: dict[str, str] = {}
        for role, (filename, pem) in key_files.items():
            p = out_dir / filename
            p.write_text(pem, encoding="utf-8")
            written_keys[role] = str(p)
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed writing key artifacts to {out_dir}: {exc}") from exc

    summary: dict[str, Any] = {
        "bundle_id": bundle_id,
        "alg": "EdDSA",
        "not_after": not_after,
        "trust_bundle": str(trust_path),
        "keys": written_keys,
        "kids": {
            "workload": WORKLOAD_DEV_KID,
            "manifest_signer": MANIFEST_DEV_KID,
            "policy_signer": POLICY_DEV_KID,
            "approval_signer": APPROVAL_DEV_KID,
            "ledger_verifier": LEDGER_DEV_KID,
        },
        "ledger_issuer_id": LEDGER_DEV_ISSUER_ID,
    }
    if signed_outputs is not None:
        summary["signed_bundles"] = signed_outputs
    return summary
