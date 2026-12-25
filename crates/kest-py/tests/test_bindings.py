from __future__ import annotations

import json
import typing

import kest_kernel
import pytest
from conftest import make_bundle_fixture, sha256_hex

EXPECTED_DENIAL_CODES: tuple[str, ...] = (
    "NON_CANONICAL_PAYLOAD",
    "MANIFEST_SIGNATURE_INVALID",
    "POLICY_SIGNATURE_INVALID",
    "MANIFEST_POP_FAILED",
    "MANIFEST_EXPIRED",
    "BUNDLE_ROLLBACK_DETECTED",
    "TOKEN_ROLLBACK_DETECTED",
    "MANIFEST_CEILING_EXCEEDED",
    "SESSION_LOCKED",
    "CHINESE_WALL_CONFLICT",
    "POST_RESPONSE_ZONE_VIOLATION",
    "LETHAL_TRIFECTA_BLOCK",
    "CONFUSED_DEPUTY_BLOCK",
    "SUBAGENT_UNCHARTERED",
    "MAX_DEPTH_EXCEEDED",
    "UPWARD_TAINT_REJECTED",
    "UNSAFE_QUARANTINE_SCHEMA",
    "UNTAGGED_MULTITENANT_RESPONSE",
    "TOOL_UNCLASSIFIED",
    "EXECUTION_PERMIT_MISSING",
    "SESSION_STORE_UNAVAILABLE",
    "LEDGER_WRITE_FAILED",
    "RESPONSE_SIZE_EXCEEDED",
    "SHADOW_WINDOW_EXPIRED",
    "APPROVAL_REPLAYED",
    "APPROVAL_ARGS_MISMATCH",
    "APPROVAL_SIGNER_UNTRUSTED",
    "APPROVAL_CANNOT_OVERRIDE_INVARIANT",
    "MCP_HEADER_BODY_MISMATCH",
    "CEDAR_DEFAULT_DENY",
    "RECEIPT_MISSING",
    "RECEIPT_VERIFICATION_FAILED",
    "STATELESS_STORE_REQUIRED",
)


def test_denial_code_variants_and_immutability() -> None:
    assert len(EXPECTED_DENIAL_CODES) == 33
    seen_hashes: set[int] = set()
    for name in EXPECTED_DENIAL_CODES:
        member = getattr(kest_kernel.DenialCode, name)
        assert member.value == name
        assert str(member) == name
        assert kest_kernel.DenialCode.from_str(name) == member
        seen_hashes.add(hash(member))
    assert len(seen_hashes) == 33

    with pytest.raises(ValueError):
        kest_kernel.DenialCode.from_str("UNKNOWN_DENIAL_CODE")

    sample = kest_kernel.DenialCode.LETHAL_TRIFECTA_BLOCK
    with pytest.raises(AttributeError):
        typing.cast(typing.Any, sample).value = "MUTATED"


def test_jcs_crypto_and_request_hashing() -> None:
    canon = kest_kernel.canonicalize_jcs('{"z":1,"neg":-0.0,"a":true}')
    assert isinstance(canon, bytes)
    assert canon == b'{"a":true,"neg":0,"z":1}'

    with pytest.raises(ValueError):
        kest_kernel.canonicalize_jcs("{invalid")

    ed_priv, ed_jwk = kest_kernel.generate_keypair("EdDSA")
    assert "BEGIN PRIVATE KEY" in ed_priv
    assert json.loads(ed_jwk)["crv"] == "Ed25519"

    es_priv, es_jwk = kest_kernel.generate_keypair("ES256")
    assert "BEGIN PRIVATE KEY" in es_priv
    assert json.loads(es_jwk)["crv"] == "P-256"

    with pytest.raises(ValueError):
        kest_kernel.generate_keypair("RS256")

    jws = kest_kernel.sign_jws_jcs("application/kest-pop+jws", "k1", "ES256", es_priv, '{"x":1}')
    assert len(jws.split(".")) == 3

    h1 = kest_kernel.compute_http_request_sha256(
        "post", "HTTPS://API.Example.COM:443", "/v1/tools?", b'{"k":"v"}'
    )
    h2 = kest_kernel.compute_http_request_sha256(
        "POST", "https://api.example.com", "/v1/tools", b'{"k":"v"}'
    )
    assert h1 == h2 and len(h1) == 64

    m1 = kest_kernel.compute_mcp_request_sha256(
        "tools/call",
        "crm_search",
        '{"name":"crm_search","arguments":{"a":1},"_meta":{"Kest-Lineage":"l","progressToken":"p1"}}',
    )
    m2 = kest_kernel.compute_mcp_request_sha256(
        "tools/call",
        "crm_search",
        '{"name":"crm_search","arguments":{"a":1},"_meta":{"progressToken":"p1"}}',
    )
    assert m1 == m2 and len(m1) == 64


def test_compiled_bundle_evaluate_all_five_events_and_frozen_types() -> None:
    fx = make_bundle_fixture()

    m_check = json.loads(
        kest_kernel.verify_manifest_only(fx.trust_bundle_json, fx.manifest_jws, fx.now_utc)
    )
    assert m_check["valid"] is True
    assert m_check["bundle_epoch"] == 12
    assert m_check["agents"]["research-lead"]["enforcement_mode"] == "enforce"

    m_expired = json.loads(
        kest_kernel.verify_manifest_only(fx.trust_bundle_json, fx.manifest_jws, fx.now_utc + 20_000)
    )
    assert m_expired["valid"] is False
    assert m_expired["error_code"] == "MANIFEST_EXPIRED"

    with pytest.raises(ValueError):
        kest_kernel.CompiledBundle.from_bundles(
            fx.trust_bundle_json, "bad.jws.tok", fx.policy_jws, fx.now_utc
        )

    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )
    assert bundle.bundle_epoch == 12
    assert bundle.revocation_epoch == 4
    assert bundle.manifest_digest == fx.manifest_digest
    assert bundle.policy_digest == fx.policy_digest

    with pytest.raises(AttributeError):
        typing.cast(typing.Any, bundle).bundle_epoch = 999

    child_limits_json = bundle.charter_effective_limits_json("quarantine-worker")
    assert json.loads(child_limits_json)["lineage_chain"] == ["quarantine-worker"]
    with pytest.raises(ValueError):
        bundle.charter_effective_limits_json("nonexistent-agent")

    # 1. ToolCall (Allow with ExecutionPermitSpec + normalized_request_sha256)
    req_sha = sha256_hex(b"req-1")
    eff_tc = bundle.evaluate(
        fx.now_utc,
        fx.snapshot_json,
        json.dumps(
            {
                "kind": "ToolCall",
                "entry_id": "e1",
                "scope_id": "root",
                "tool_id": "crm_search",
                "args_json": {"account_id": "a1"},
                "target_aud": "local",
                "normalized_request_sha256": req_sha,
            }
        ),
        "{}",
    )
    assert eff_tc.decision == "Allow"
    assert eff_tc.denial_code is None
    assert eff_tc.permit_spec is not None
    assert eff_tc.permit_spec.bound_request_sha256 == req_sha
    assert eff_tc.permit_spec.max_response_bytes == 2048
    assert eff_tc.permit_spec.allow_private_egress is False
    assert eff_tc.intent_draft_json is not None
    assert json.loads(eff_tc.intent_draft_json)["worst_zones"] == ["Client_A"]

    # Value equality, hashing, module metadata, and frozen immutability
    eff_tc_repeat = bundle.evaluate(
        fx.now_utc,
        fx.snapshot_json,
        json.dumps(
            {
                "kind": "ToolCall",
                "entry_id": "e1",
                "scope_id": "root",
                "tool_id": "crm_search",
                "args_json": {"account_id": "a1"},
                "target_aud": "local",
                "normalized_request_sha256": req_sha,
            }
        ),
        "{}",
    )
    assert eff_tc.permit_spec == eff_tc.permit_spec
    assert eff_tc == eff_tc_repeat
    assert hash(eff_tc) == hash(eff_tc_repeat)
    assert hash(eff_tc.permit_spec) == hash(eff_tc_repeat.permit_spec)
    assert eff_tc.permit_spec in {eff_tc_repeat.permit_spec}
    assert kest_kernel.DenialCode.__module__ == "kest_kernel._kest_kernel"
    assert kest_kernel.ExecutionPermitSpec.__module__ == "kest_kernel._kest_kernel"
    assert kest_kernel.KernelEffect.__module__ == "kest_kernel._kest_kernel"
    assert kest_kernel.CompiledBundle.__module__ == "kest_kernel._kest_kernel"

    with pytest.raises(AttributeError):
        typing.cast(typing.Any, eff_tc).decision = "Deny"
    with pytest.raises(AttributeError):
        typing.cast(typing.Any, eff_tc.permit_spec).max_response_bytes = 999999

    # 1b. ToolCall Deny (Lethal Trifecta + Approval Receipt clears Confused Deputy)
    snap = json.loads(fx.snapshot_json)
    snap["scope_taints"]["root"] = {"untrusted_input": 1, "sensitive_data": 1}
    eff_deny = bundle.evaluate(
        fx.now_utc,
        json.dumps(snap),
        json.dumps(
            {
                "kind": "ToolCall",
                "entry_id": "e2",
                "scope_id": "root",
                "tool_id": "http_get",
                "args_json": {},
                "target_aud": "local",
            }
        ),
        "{}",
    )
    assert eff_deny.decision == "Deny"
    assert eff_deny.denial_code == kest_kernel.DenialCode.LETHAL_TRIFECTA_BLOCK

    args = {"service": "prod-api"}
    args_sha = sha256_hex(kest_kernel.canonicalize_jcs(json.dumps(args)))
    appr_jws = kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws",
        "a-kid",
        "ES256",
        fx.approval_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "a-kid",
                "session_id": "sess-py-1",
                "agent_id": "research-lead",
                "tool_id": "restart_service",
                "args_sha256": args_sha,
                "iat": fx.now_utc,
                "exp": fx.now_utc + 300,
                "jti": "appr-py-1",
            }
        ),
    )
    eff_appr = bundle.evaluate(
        fx.now_utc,
        json.dumps(snap),
        json.dumps(
            {
                "kind": "ToolCall",
                "entry_id": "e2b",
                "scope_id": "root",
                "tool_id": "restart_service",
                "args_json": args,
                "target_aud": "local",
            }
        ),
        json.dumps({"approval_jws": appr_jws}),
    )
    assert eff_appr.decision == "Allow"
    assert eff_appr.consumed_approval_jti == ("appr-py-1", fx.now_utc + 300)

    # 2. ToolResponseInspect
    eff_resp = bundle.evaluate(
        fx.now_utc,
        fx.snapshot_json,
        json.dumps(
            {
                "kind": "ToolResponseInspect",
                "entry_id": "e3",
                "scope_id": "root",
                "tool_id": "crm_search",
                "pre_scoped_zone": "Client_A",
                "response_bytes": list(b'{"records":[{"account_id":"a1"}]}'),
            }
        ),
        "{}",
    )
    assert eff_resp.decision == "Allow"
    assert "Client_A" in json.loads(eff_resp.state_mutations_json)["added_observed_zones"]

    # 3. HandoffOut & 4. HandoffIn
    eff_ho = bundle.evaluate(
        fx.now_utc,
        fx.snapshot_json,
        json.dumps(
            {
                "kind": "HandoffOut",
                "entry_id": "e4",
                "issuer_agent_id": "research-lead",
                "signer_kid": "lead-k1",
                "signer_alg": "EdDSA",
                "parent_scope_id": "root",
                "child_scope_id": "child-1",
                "subject_agent_id": "quarantine-worker",
                "ttl_seconds": 300,
            }
        ),
        "{}",
    )
    assert eff_ho.decision == "Allow"
    assert eff_ho.lineage_claims_out_json is not None
    lineage_jws = kest_kernel.sign_jws_jcs(
        "application/kest-lineage+jws",
        "lead-k1",
        "EdDSA",
        fx.lead_priv,
        eff_ho.lineage_claims_out_json,
    )
    pop_req = kest_kernel.compute_mcp_request_sha256("tools/call", "crm_search", "{}")
    pop_jws = kest_kernel.sign_jws_jcs(
        "application/kest-pop+jws",
        "lead-k1",
        "EdDSA",
        fx.lead_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "lead-k1",
                "agent_id": "research-lead",
                "aud": "mcp://worker",
                "manifest_digest": fx.manifest_digest,
                "request_sha256": pop_req,
                "iat": fx.now_utc,
                "exp": fx.now_utc + 120,
                "jti": "pop-py-1",
            }
        ),
    )

    recv_snap = json.loads(fx.snapshot_json)
    recv_snap["local_agent_id"] = "quarantine-worker"
    recv_snap["scope_id"] = "child-1"
    eff_hi = bundle.evaluate(
        fx.now_utc,
        json.dumps(recv_snap),
        json.dumps(
            {
                "kind": "HandoffIn",
                "entry_id": "e5",
                "target_aud": "mcp://worker",
                "expected_pop_sha256": pop_req,
                "lineage_jws": lineage_jws,
                "local_charter_limits": json.loads(child_limits_json),
            }
        ),
        json.dumps({"pop_jws": pop_jws, "max_bundle_epoch": 12, "max_revocation_epoch": 4}),
    )
    assert eff_hi.decision == "Allow"
    assert eff_hi.consumed_pop_jti == ("pop-py-1", fx.now_utc + 180)

    # 5. ResultReturn (quarantined child)
    rr_snap = json.loads(fx.snapshot_json)
    rr_snap["scope_parents"]["child-1"] = "root"
    rr_snap["scope_limits"]["child-1"] = {
        "agent_id": "quarantine-worker",
        "effective_limits": json.loads(child_limits_json),
        "remaining_depth": 0,
    }
    rr_snap["scope_taints"]["child-1"] = {"untrusted_input": 2, "sensitive_data": 2}
    eff_rr = bundle.evaluate(
        fx.now_utc,
        json.dumps(rr_snap),
        json.dumps(
            {
                "kind": "ResultReturn",
                "entry_id": "e6",
                "parent_scope_id": "root",
                "child_scope_id": "child-1",
                "quarantine_schema_id": "summary_v1",
                "payload_json": {"ok": True, "count": 5},
            }
        ),
        "{}",
    )
    assert eff_rr.decision == "Allow"
    rr_mut = json.loads(eff_rr.state_mutations_json)
    assert rr_mut["added_scope_taints"] == {}
    assert rr_mut["increment_quarantined_returns"] == 1


def test_shadow_mode_and_verify_ledger_chain() -> None:
    fx = make_bundle_fixture(enforcement_mode="shadow", shadow_expires_at=1_700_000_500)
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )
    snap = json.loads(fx.snapshot_json)
    snap["observed_zones"] = ["Client_B"]
    shd = bundle.evaluate(
        fx.now_utc,
        json.dumps(snap),
        json.dumps(
            {
                "kind": "ToolCall",
                "entry_id": "e-shd",
                "scope_id": "root",
                "tool_id": "crm_search",
                "args_json": {"account_id": "a1"},
                "target_aud": "local",
            }
        ),
        "{}",
    )
    assert shd.decision == "ShadowAllow"
    assert shd.denial_code == kest_kernel.DenialCode.CHINESE_WALL_CONFLICT

    e0 = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        "l-kid",
        "EdDSA",
        fx.ledger_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "l-kid",
                "issuer_id": "svc-py",
                "entry_id": "le-0",
                "parent_hashes": [],
                "session_id": "sess-py-1",
                "scope_id": "root",
                "seq": 0,
                "event_kind": "INTENT",
                "action_kind": "ToolCall",
                "denial_code": None,
                "tool_id": "read_email",
                "zone_id": None,
                "bundle_epoch": 12,
                "manifest_digest": fx.manifest_digest,
                "enforcement_mode": "enforce",
                "matched_cedar_rule_ids": ["org:allow-safe"],
                "payload_sha256": sha256_hex(b"p0"),
                "approval_jti": None,
                "approver_kid": None,
                "witnessed_peer": None,
                "created_at_utc": fx.now_utc,
            }
        ),
    )
    tip0 = sha256_hex(e0.encode("utf-8"))
    e1 = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        "l-kid",
        "EdDSA",
        fx.ledger_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "l-kid",
                "issuer_id": "svc-py",
                "entry_id": "le-1",
                "parent_hashes": [tip0],
                "session_id": "sess-py-1",
                "scope_id": "root",
                "seq": 1,
                "event_kind": "INDETERMINATE",
                "action_kind": "ToolCall",
                "denial_code": None,
                "tool_id": "read_email",
                "zone_id": None,
                "bundle_epoch": 12,
                "manifest_digest": fx.manifest_digest,
                "enforcement_mode": "enforce",
                "matched_cedar_rule_ids": [],
                "payload_sha256": sha256_hex(b"p1"),
                "approval_jti": None,
                "approver_kid": None,
                "witnessed_peer": None,
                "created_at_utc": fx.now_utc + 1,
            }
        ),
    )

    rep = json.loads(kest_kernel.verify_ledger_chain(fx.trust_bundle_json, [e0, e1], []))
    assert rep["merkle_verified"] is True
    assert rep["verified_entries"] == 2
    assert rep["indeterminate_entries"] == 1
    assert rep["sessions_verified"] == 1

    tampered = e1[:-3] + ("X" if e1[-3] != "X" else "Y") + e1[-2:]
    bad_rep = json.loads(kest_kernel.verify_ledger_chain(fx.trust_bundle_json, [e0, tampered], []))
    assert bad_rep["merkle_verified"] is False
    assert len(bad_rep["failures"]) == 1

    # Structured ValueError across malformed FFI inputs (never panic)
    with pytest.raises(ValueError):
        bundle.evaluate(fx.now_utc, "{not-json", "{}", "{}")
    with pytest.raises(ValueError):
        bundle.evaluate(fx.now_utc, fx.snapshot_json, "{not-json", "{}")
    with pytest.raises(ValueError):
        bundle.evaluate(
            fx.now_utc,
            fx.snapshot_json,
            json.dumps(
                {
                    "kind": "ToolCall",
                    "entry_id": "e-bad",
                    "scope_id": "root",
                    "tool_id": "crm_search",
                    "args_json": {},
                }
            ),
            "{not-json",
        )
    with pytest.raises(ValueError):
        kest_kernel.verify_manifest_only("{not-json", fx.manifest_jws, fx.now_utc)
    with pytest.raises(ValueError):
        kest_kernel.verify_ledger_chain("{not-json", [e0], [])
    with pytest.raises(ValueError):
        kest_kernel.verify_ledger_chain("{}", [e0], [])
    with pytest.raises(ValueError):
        kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws", "l-kid", "RS256", fx.ledger_priv, "{}"
        )
    with pytest.raises(ValueError):
        kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws", "l-kid", "ES256", fx.ledger_priv, "{}"
        )
    with pytest.raises(ValueError):
        kest_kernel.sign_jws_jcs("application/kest-entry+jws", "l-kid", "EdDSA", "not-a-pem", "{}")
    with pytest.raises(ValueError):
        kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws", "l-kid", "EdDSA", fx.ledger_priv, "{bad"
        )
    with pytest.raises(ValueError):
        kest_kernel.compute_http_request_sha256("", "https://example.com", "/", b"")
    with pytest.raises(ValueError):
        kest_kernel.compute_http_request_sha256("GET", "not-a-url", "/", b"")
    with pytest.raises(ValueError):
        kest_kernel.compute_mcp_request_sha256("srv", "tool", "{not-json")


def test_v23_mcp_receipt_bindings() -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )

    m_check = json.loads(
        kest_kernel.verify_manifest_only(fx.trust_bundle_json, fx.manifest_jws, fx.now_utc)
    )
    assert m_check["agents"]["research-lead"]["store_mode"] == "durable"
    assert bundle.agent_store_mode("research-lead") == "durable"
    assert bundle.tool_remote_aud("crm_search") is None

    with pytest.raises(ValueError):
        bundle.agent_store_mode("unknown-agent")

    resp_with_rcpt = json.dumps(
        {
            "content": [{"type": "text", "text": '{"ok":true}'}],
            "isError": False,
            "_meta": {"Kest-Receipt": "hdr.pay.sig"},
        }
    )
    resp_clean = json.dumps(
        {"content": [{"type": "text", "text": '{"ok":true}'}], "isError": False}
    )
    sha_a, len_a = kest_kernel.compute_mcp_response_sha256(resp_with_rcpt)
    sha_b, len_b = kest_kernel.compute_mcp_response_sha256(resp_clean)
    assert sha_a == sha_b
    assert len_a == len_b
    assert len(sha_a) == 64

    claims = {
        "schema_version": "2.3",
        "kid": "lead-k1",
        "issuer_agent_id": "research-lead",
        "caller_agent_id": "research-lead",
        "session_id": "sess-py-1",
        "scope_id": "root",
        "tool_id": "crm_search",
        "pop_jti": "pop-1",
        "request_sha256": sha256_hex(b"req"),
        "response_sha256": sha_a,
        "manifest_digest": fx.manifest_digest,
        "bundle_epoch": 12,
        "revocation_epoch": 4,
        "enforcement_mode": "enforce",
        "verifier_mode": "durable",
        "decision": "Allow",
        "denial_code": None,
        "added_taints": ["sensitive_data"],
        "observed_zones": ["Client_A"],
        "session_locked": False,
        "zones_truncated": False,
        "witnessed_peer": None,
        "iat": fx.now_utc,
        "exp": fx.now_utc + 300,
    }
    finalized = bundle.finalize_mcp_receipt(
        json.dumps(claims),
        "EdDSA",
        None,
        {},
        [],
        override_decision="Deny",
        override_denial_code="POST_RESPONSE_ZONE_VIOLATION",
        override_session_locked=True,
    )
    assert finalized is not None
    parsed = json.loads(finalized)
    assert parsed["decision"] == "Deny"
    assert parsed["denial_code"] == "POST_RESPONSE_ZONE_VIOLATION"
    assert parsed["session_locked"] is True
    assert parsed["added_taints"] == []

    # Minimal overflow still > 4,096 bytes -> None
    huge = dict(claims, scope_id="s" * 4000)
    assert bundle.finalize_mcp_receipt(json.dumps(huge), "EdDSA", None, {}, []) is None

    # Raw bytes inspection on local tool works without list-of-int JSON inflation
    eff_local = bundle.inspect_mcp_response_bytes(
        fx.snapshot_json,
        "root",
        "crm_search",
        "Client_A",
        None,
        None,
        None,
        None,
        b'{"records":[{"account_id":"a1"}]}',
        fx.now_utc,
    )
    assert eff_local.decision == "Allow"
    assert eff_local.witnessed_peer_json is None
    assert eff_local.receipt_claims_out_json is None
