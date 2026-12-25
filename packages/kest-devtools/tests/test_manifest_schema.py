from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema  # type: ignore[import-untyped]
from kest_devtools.audit.static_scan import run_static_audit
from kest_devtools.keygen import run_dev_keygen
from kest_devtools.templates import get_template_dir
from kest_devtools.verify import verify_manifest_file

SCHEMA_URL = "https://kest.sh/schemas/manifest.v2.schema.json"
REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "schemas" / "manifest.v2.schema.json"
SKILL_SCHEMA_PATH = (
    REPO_ROOT
    / "packages"
    / "kest-devtools"
    / "skills"
    / "kest-policy-draft"
    / "references"
    / "manifest.v2.schema.json"
)


def _load_schema() -> dict[str, Any]:
    return dict(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def test_skill_bundled_manifest_schema_matches_canonical() -> None:
    assert SKILL_SCHEMA_PATH.is_file()
    assert SKILL_SCHEMA_PATH.read_bytes() == SCHEMA_PATH.read_bytes()


def test_manifest_schema_is_valid_draft_2020_12() -> None:
    schema = _load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$id"] == SCHEMA_URL


def test_starter_templates_validate_with_and_without_dollar_schema() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())
    for template_name in ("devsecops", "research"):
        tpl_path = get_template_dir(template_name) / "manifest.json"
        raw = json.loads(tpl_path.read_text(encoding="utf-8"))
        validator.validate(raw)

        with_schema = {"$schema": SCHEMA_URL, **raw}
        validator.validate(with_schema)


def test_manifest_schema_rejects_invalid_patterns() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())
    base = json.loads((get_template_dir("research") / "manifest.json").read_text(encoding="utf-8"))

    # 1. Shadow mode without integer shadow_expires_at must fail
    bad_shadow = copy.deepcopy(base)
    bad_shadow["agents"]["research-lead"]["enforcement_mode"] = "shadow"
    bad_shadow["agents"]["research-lead"]["shadow_expires_at"] = None
    assert list(validator.iter_errors(bad_shadow))

    # 2. Wildcard '*' in allowed_tools must fail
    bad_wildcard = copy.deepcopy(base)
    bad_wildcard["agents"]["research-lead"]["allowed_tools"].append("read_*")
    assert list(validator.iter_errors(bad_wildcard))

    # 3. Forbidden '$ref' in quarantine_schemas must fail
    bad_ref = copy.deepcopy(base)
    bad_ref["quarantine_schemas"]["bad"] = {
        "type": "object",
        "additionalProperties": False,
        "$ref": "#/x",
    }
    assert list(validator.iter_errors(bad_ref))

    # 4. Object quarantine schema missing additionalProperties: false must fail
    bad_obj = copy.deepcopy(base)
    bad_obj["quarantine_schemas"]["open_obj"] = {"type": "object", "properties": {}}
    assert list(validator.iter_errors(bad_obj))

    # 5. Object quarantine schema missing properties must fail
    bad_obj_no_props = copy.deepcopy(base)
    bad_obj_no_props["quarantine_schemas"]["no_props"] = {
        "type": "object",
        "additionalProperties": False,
    }
    assert list(validator.iter_errors(bad_obj_no_props))

    # 6. String quarantine schema missing both enum and pattern must fail
    bad_str_empty = copy.deepcopy(base)
    bad_str_empty["quarantine_schemas"]["bare_str"] = {"type": "string"}
    assert list(validator.iter_errors(bad_str_empty))

    # 7. String quarantine schema mixing enum and pattern must fail
    bad_str_both = copy.deepcopy(base)
    bad_str_both["quarantine_schemas"]["both_str"] = {
        "type": "string",
        "enum": ["A"],
        "pattern": "^[A-Z]$",
    }
    assert list(validator.iter_errors(bad_str_both))


def test_manifest_with_dollar_schema_signs_verifies_and_audits_clean(tmp_path: Path) -> None:
    src_dir = tmp_path / "bundle-src"
    src_dir.mkdir()
    tpl_dir = get_template_dir("devsecops")
    manifest = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest_with_schema = {"$schema": SCHEMA_URL, **manifest}
    (src_dir / "manifest.json").write_text(json.dumps(manifest_with_schema), encoding="utf-8")
    (src_dir / "policy.cedar").write_text(
        (tpl_dir / "policy.cedar").read_text(encoding="utf-8"), encoding="utf-8"
    )

    out_dir = tmp_path / "signed"
    run_dev_keygen(out_dir=out_dir, bundle_id="schema-test", sign_dir=src_dir)

    report, exit_code = verify_manifest_file(
        manifest_path=out_dir / "manifest.jws",
        trust_bundle_path=out_dir / "trust_bundle.json",
        policy_path=out_dir / "policy.jws",
        agent_id="secops-triage",
    )
    assert exit_code == 0, report
    assert report["valid"] is True

    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "agent.py").write_text(
        "from kest import KestRuntime, KestSession\n\n"
        "async def read_logs(runtime: KestRuntime, session: KestSession) -> str:\n"
        '    async with runtime.guard(session, "read_logs", {"service": "auth"}):\n'
        '        return "ok"\n',
        encoding="utf-8",
    )
    audit_report, audit_exit = run_static_audit(
        target_dir=app_dir,
        manifest_path=out_dir / "manifest.jws",
        policy_path=out_dir / "policy.jws",
        inventory_path=tmp_path / "inventory.json",
        trust_bundle_path=out_dir / "trust_bundle.json",
    )
    assert audit_exit == 0, audit_report


def test_manifest_schema_v23_option_a_and_version_gating() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())
    base = json.loads((get_template_dir("research") / "manifest.json").read_text(encoding="utf-8"))

    # 1. Legacy schema_version "2.0" rejects non-null store_mode and remote_aud, allows null
    v20_bad_sm = copy.deepcopy(base)
    v20_bad_sm["agents"]["research-lead"]["store_mode"] = "durable"
    assert list(validator.iter_errors(v20_bad_sm))

    v20_bad_ra = copy.deepcopy(base)
    first_tool = next(iter(v20_bad_ra["tool_registry"]))
    v20_bad_ra["tool_registry"][first_tool]["remote_aud"] = "research-lead"
    assert list(validator.iter_errors(v20_bad_ra))

    v20_nulls = copy.deepcopy(base)
    v20_nulls["agents"]["research-lead"]["store_mode"] = None
    v20_nulls["tool_registry"][first_tool]["remote_aud"] = None
    validator.validate(v20_nulls)

    # 2. schema_version "2.3" accepts valid stateless_verifier charter with [] or ["none"]
    v23_ok = copy.deepcopy(base)
    v23_ok["schema_version"] = "2.3"
    v23_ok["tool_registry"][first_tool]["remote_aud"] = "ro-mcp"
    v23_ok["agents"]["ro-mcp"] = {
        "identities": [],
        "enforcement_mode": "enforce",
        "store_mode": "stateless_verifier",
        "allowed_tools": [first_tool],
        "allowed_zones": [],
        "allowed_egress_classes": [],
        "allowed_mutation_classes": ["none"],
        "allowed_quarantine_schemas": [],
        "require_quarantined_return": False,
        "allow_ephemeral_children": False,
        "max_depth": 0,
    }
    validator.validate(v23_ok)

    # 3. Option A rejects egress != "none", mutation != "none", max_depth > 0, ephemeral true
    for mutate_fn in (
        lambda a: a.update({"allowed_egress_classes": ["implicit_egress"]}),
        lambda a: a.update({"allowed_mutation_classes": ["privileged_mutation"]}),
        lambda a: a.update({"max_depth": 1}),
        lambda a: a.update({"allow_ephemeral_children": True}),
    ):
        bad = copy.deepcopy(v23_ok)
        mutate_fn(bad["agents"]["ro-mcp"])
        assert list(validator.iter_errors(bad))
