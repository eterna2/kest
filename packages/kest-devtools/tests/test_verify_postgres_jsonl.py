from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, Self

import kest_kernel
import pytest
import pytest_asyncio
from kest_devtools.explain import explain_jsonl_session, explain_postgres_session
from kest_devtools.keygen import DevtoolsUsageError
from kest_devtools.verify import (
    verify_jsonl_ledger,
    verify_ledger_files,
    verify_postgres_ledger,
)
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestRuntime,
    SignerConfig,
)
from kest_runtime.stores._postgres_schema import render_postgres_schema_sql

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


def _make_env() -> dict[str, Any]:
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub = kest_kernel.generate_keypair("ES256")
    l1_priv, l1_pub = kest_kernel.generate_keypair("EdDSA")
    l2_priv, l2_pub = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
    trust = {
        "schema_version": "2.0",
        "bundle_id": "devtools-pg-bundle",
        "manifest_signers": [
            {"kid": "m1", "alg": "EdDSA", "jwk": json.loads(m_pub), "not_after": 2_000_000_000}
        ],
        "policy_signers": [
            {"kid": "p1", "alg": "EdDSA", "jwk": json.loads(p_pub), "not_after": 2_000_000_000}
        ],
        "approval_signers": [
            {"kid": "a1", "alg": "ES256", "jwk": json.loads(a_pub), "not_after": 2_000_000_000}
        ],
        "ledger_verifiers": [
            {
                "kid": "la",
                "issuer_id": "svc-a",
                "alg": "EdDSA",
                "jwk": json.loads(l1_pub),
                "not_after": 2_000_000_000,
            },
            {
                "kid": "lb",
                "issuer_id": "svc-b",
                "alg": "EdDSA",
                "jwk": json.loads(l2_pub),
                "not_after": 2_000_000_000,
            },
        ],
    }
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 3,
        "revocation_epoch": 3,
        "exp": 1_900_000_000,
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
        },
        "agents": {
            aid: {
                "identities": [
                    {
                        "kid": "w1",
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub),
                        "not_after": 2_000_000_000,
                    }
                ],
                "enforcement_mode": "enforce",
                "allowed_tools": ["read_pub", "crm_a"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 2,
            }
            for aid in ("agent-a", "agent-b")
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 3,
        "revocation_epoch": 3,
        "exp": 1_900_000_000,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-tools") permit(principal, action == Kest::Action::"ToolCall", resource);\n'
            '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    return {
        "trust_json": json.dumps(trust),
        "m_jws": kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
        ),
        "p_jws": kest_kernel.sign_jws_jcs(
            "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
        ),
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "la_signer": SignerConfig(
            kid="la", alg="EdDSA", private_pkcs8_pem=l1_priv, issuer_id="svc-a"
        ),
        "lb_signer": SignerConfig(
            kid="lb", alg="EdDSA", private_pkcs8_pem=l2_priv, issuer_id="svc-b"
        ),
    }


def _sign_row(
    signer: SignerConfig,
    *,
    agent_id: str,
    session_id: str,
    entry_id: str,
    seq: int,
    parent_hashes: list[str],
    created_at_utc: int = 1_700_000_000,
    event_kind: str = "INTENT",
    action_kind: str = "ToolCall",
    denial_code: str | None = None,
    witnessed_peer: dict[str, str] | None = None,
) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "schema_version": "2.0",
        "kid": signer.kid,
        "issuer_id": signer.issuer_id,
        "entry_id": entry_id,
        "session_id": session_id,
        "scope_id": "root",
        "seq": seq,
        "parent_hashes": parent_hashes,
        "event_kind": event_kind,
        "action_kind": action_kind,
        "denial_code": denial_code,
        "tool_id": "read_pub",
        "zone_id": None,
        "bundle_epoch": 3,
        "manifest_digest": "m" * 64,
        "enforcement_mode": "enforce",
        "matched_cedar_rule_ids": ["allow-tools"],
        "payload_sha256": "p" * 64,
        "created_at_utc": created_at_utc,
        "approval_jti": None,
        "approver_kid": None,
    }
    if witnessed_peer is not None:
        claims["witnessed_peer"] = witnessed_peer
    jws = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        signer.kid,
        signer.alg,
        signer.private_pkcs8_pem,
        json.dumps(claims),
    )
    sha = hashlib.sha256(jws.encode("utf-8")).hexdigest()
    return {
        "entry_id": entry_id,
        "agent_id": agent_id,
        "session_id": session_id,
        "seq": seq,
        "parent_hashes_json": json.dumps(parent_hashes),
        "event_kind": event_kind,
        "denial_code": denial_code,
        "entry_sha256": sha,
        "jws_compact": jws,
        "created_at_utc": created_at_utc,
    }


def _write_jsonl(path: Path, rows: list[dict[str, Any]], *, add_blank: bool = False) -> None:
    lines = [json.dumps(r) for r in rows]
    if add_blank:
        lines.insert(1, "")
        lines.append("   ")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _require_pg_dsns() -> tuple[str, str, str]:
    admin = os.environ.get("KEST_TEST_PG_ADMIN_DSN", "").strip()
    runtime = os.environ.get("KEST_TEST_PG_DSN", "").strip()
    verifier = os.environ.get("KEST_TEST_PG_VERIFIER_DSN", "").strip()
    require = os.environ.get("KEST_CI_REQUIRE_PG", "").strip() == "1"
    if not admin or not runtime or not verifier:
        msg = "KEST_TEST_PG_{ADMIN,DSN,VERIFIER}_DSN required for live PostgreSQL verify tests"
        if require:
            pytest.fail(msg)
        pytest.skip(msg)
    return admin, runtime, verifier


def _grant_sql(schema: str) -> str:
    return """
GRANT USAGE ON SCHEMA __S__ TO kest_runtime_role;
GRANT SELECT ON __S__.kest_schema_version TO kest_runtime_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    __S__.session_state,
    __S__.unpersisted_handoff_heads,
    __S__.consumed_jtis,
    __S__.epoch_watermarks,
    __S__.pruned_watermarks,
    __S__.inflight_intents,
    __S__.session_tombstones
  TO kest_runtime_role;
GRANT SELECT, INSERT ON __S__.ledger_entries TO kest_runtime_role;
REVOKE UPDATE, DELETE, TRUNCATE ON __S__.ledger_entries FROM kest_runtime_role;
GRANT USAGE ON SCHEMA __S__ TO kest_verifier_role;
GRANT SELECT ON ALL TABLES IN SCHEMA __S__ TO kest_verifier_role;
""".replace("__S__", schema)


@pytest_asyncio.fixture
async def pg_env() -> AsyncIterator[tuple[str, str, str, str]]:
    admin_dsn, runtime_dsn, verifier_dsn = _require_pg_dsns()
    psycopg = pytest.importorskip("psycopg")
    sql = psycopg.sql
    schema = f"kest_v_{uuid.uuid4().hex[:8]}"
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
        await conn.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kest_runtime_role') THEN
                    CREATE ROLE kest_runtime_role NOLOGIN;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kest_verifier_role') THEN
                    CREATE ROLE kest_verifier_role NOLOGIN;
                END IF;
            END
            $$;
            """
        )
        await conn.execute(render_postgres_schema_sql(schema))
        await conn.execute(_grant_sql(schema))
    try:
        yield schema, admin_dsn, runtime_dsn, verifier_dsn
    finally:
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
            await conn.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema))
            )


def test_jsonl_validation_archived_prefix_completeness_and_witness_spy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = _make_env()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(env["trust_json"], encoding="utf-8")

    r0 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="s-1",
        entry_id="e-0",
        seq=0,
        parent_hashes=[],
    )
    r1 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="s-1",
        entry_id="e-1",
        seq=1,
        parent_hashes=[r0["entry_sha256"]],
        event_kind="OUTCOME",
    )
    b0 = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="s-1",
        entry_id="eb-0",
        seq=0,
        parent_hashes=[r1["entry_sha256"]],
        event_kind="OUTCOME",
        action_kind="HandoffIn",
        witnessed_peer={"session_id": "s-1", "entry_id": "e-1", "tip_hash": r1["entry_sha256"]},
    )

    ledger_path = tmp_path / "ledger.jsonl"
    _write_jsonl(ledger_path, [r0, r1, b0], add_blank=True)

    # Spy confirms Rust verify_ledger_chain is called EXACTLY once per session slice
    call_count = 0
    orig_verify = kest_kernel.verify_ledger_chain

    def _spy(*args: Any, **kwargs: Any) -> str:
        nonlocal call_count
        if args[1]:  # ignore empty validate_trust_bundle_file probe
            call_count += 1
        return str(orig_verify(*args, **kwargs))

    monkeypatch.setattr(kest_kernel, "verify_ledger_chain", _spy)
    rep, rc = verify_jsonl_ledger(jsonl_path=ledger_path, trust_bundle_path=trust_path)
    assert rc == 0 and rep["merkle_verified"] is True, rep
    assert call_count == 2  # agent-a/s-1 + agent-b/s-1 (no double verification)
    assert rep["segments_verified"] == 0
    assert rep["segment_chain_verified"] is None
    assert rep["completeness_scope"] == "intra_session_only"
    assert len(rep["witness_checks"]) == 1
    assert rep["witness_checks"][0]["verified"] is True
    assert rep["witness_checks"][0]["peer_ledger"] == f"{ledger_path}:agent-a"

    # --since sets completeness_scope=intra_session_only even when session_state is passed
    state_path = tmp_path / "state.jsonl"
    _write_jsonl(
        state_path,
        [
            {
                "agent_id": "agent-a",
                "session_id": "s-1",
                "next_seq": 2,
                "tip_hash": r1["entry_sha256"],
                "expires_at_utc": 1_800_000_000,
                "root_hash": r0["entry_sha256"],
                "scope_taints_json": "{}",
                "coi_locks_json": "{}",
                "state_version": 2,
            },
            {
                "agent_id": "agent-b",
                "session_id": "s-1",
                "next_seq": 1,
                "tip_hash": b0["entry_sha256"],
                "expires_at_utc": 1_800_000_000,
                "root_hash": b0["entry_sha256"],
                "scope_taints_json": "{}",
                "coi_locks_json": "{}",
                "state_version": 1,
            },
        ],
    )
    rep_heads, rc_h = verify_jsonl_ledger(
        jsonl_path=ledger_path, trust_bundle_path=trust_path, session_state_jsonl_path=state_path
    )
    assert rc_h == 0 and rep_heads["completeness_scope"] == "active_heads_checked"

    rep_since, _ = verify_jsonl_ledger(
        jsonl_path=ledger_path,
        trust_bundle_path=trust_path,
        session_state_jsonl_path=state_path,
        since=1_699_999_000,
    )
    assert rep_since["completeness_scope"] == "intra_session_only"

    # Duplicate head in session_state and unpersisted_handoff_heads fails verification
    hoff_path = tmp_path / "hoff.jsonl"
    _write_jsonl(
        hoff_path,
        [
            {
                "agent_id": "agent-a",
                "session_id": "s-1",
                "root_hash": r0["entry_sha256"],
                "next_seq": 2,
                "tip_hash": r1["entry_sha256"],
                "expires_at_utc": 1_800_000_000,
            }
        ],
    )
    rep_dup, rc_dup = verify_jsonl_ledger(
        jsonl_path=ledger_path,
        trust_bundle_path=trust_path,
        session_state_jsonl_path=state_path,
        unpersisted_heads_jsonl_path=hoff_path,
    )
    assert rc_dup == 1 and any("duplicate active head" in f["reason"] for f in rep_dup["failures"])

    # Truncated tail vs session_state fails
    trunc_state = tmp_path / "trunc_state.jsonl"
    _write_jsonl(
        trunc_state,
        [
            {
                "agent_id": "agent-a",
                "session_id": "s-1",
                "next_seq": 3,
                "tip_hash": r1["entry_sha256"],
                "expires_at_utc": 1_800_000_000,
                "root_hash": r0["entry_sha256"],
            }
        ],
    )
    rep_tr, rc_tr = verify_jsonl_ledger(
        jsonl_path=ledger_path, trust_bundle_path=trust_path, session_state_jsonl_path=trunc_state
    )
    assert rc_tr == 1 and any("truncated ledger tail" in f["reason"] for f in rep_tr["failures"])

    # Explain disambiguates duplicate session_id across agents
    with pytest.raises(DevtoolsUsageError, match="multiple agent_id"):
        explain_jsonl_session(
            jsonl_path=ledger_path, session_id="s-1", trust_bundle_path=trust_path
        )
    exp_a, rc_ea = explain_jsonl_session(
        jsonl_path=ledger_path,
        session_id="s-1",
        trust_bundle_path=trust_path,
        agent_id="agent-a",
        session_state_jsonl_path=state_path,
    )
    assert rc_ea == 0 and exp_a["causal_summary"]["session_state_complete"] is True

    # --allow-archived-prefix on unsegmented JSONL slice starting at seq=1
    arch_path = tmp_path / "archived.jsonl"
    _write_jsonl(arch_path, [r1])
    rep_arch_no, rc_an = verify_jsonl_ledger(jsonl_path=arch_path, trust_bundle_path=trust_path)
    assert rc_an == 1 and rep_arch_no["merkle_verified"] is False
    rep_arch_yes, rc_ay = verify_jsonl_ledger(
        jsonl_path=arch_path, trust_bundle_path=trust_path, allow_archived_prefix=True
    )
    assert rc_ay == 0 and rep_arch_yes["archived_prefix_sessions"] == 1
    exp_arch, rc_ex_a = explain_jsonl_session(
        jsonl_path=arch_path,
        session_id="s-1",
        trust_bundle_path=trust_path,
        allow_archived_prefix=True,
    )
    assert rc_ex_a == 0 and len(exp_arch["events"]) == 1

    # Reject malformed JSON, non-dict, unsorted, bool seq, and issuer_id/kid mixing
    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not-json}\n", encoding="utf-8")
    with pytest.raises(DevtoolsUsageError, match="Malformed JSON"):
        verify_jsonl_ledger(jsonl_path=bad_json, trust_bundle_path=trust_path)

    non_dict = tmp_path / "list.jsonl"
    non_dict.write_text("[1,2,3]\n", encoding="utf-8")
    with pytest.raises(DevtoolsUsageError, match="Expected JSON object"):
        verify_jsonl_ledger(jsonl_path=non_dict, trust_bundle_path=trust_path)

    unsorted = tmp_path / "unsorted.jsonl"
    _write_jsonl(unsorted, [r1, r0])
    with pytest.raises(DevtoolsUsageError, match="Unsorted JSONL"):
        verify_jsonl_ledger(jsonl_path=unsorted, trust_bundle_path=trust_path)

    bool_seq = tmp_path / "bool.jsonl"
    bad_row = dict(r0)
    bad_row["seq"] = False
    _write_jsonl(bool_seq, [bad_row])
    with pytest.raises(DevtoolsUsageError, match="strict integer"):
        verify_jsonl_ledger(jsonl_path=bool_seq, trust_bundle_path=trust_path)

    # Cross-agent ambiguous witness entry with different entry_sha256
    amb_w1 = _sign_row(
        env["la_signer"],
        agent_id="agent-x",
        session_id="p-s",
        entry_id="p-e",
        seq=0,
        parent_hashes=[],
    )
    amb_w2 = _sign_row(
        env["lb_signer"],
        agent_id="agent-y",
        session_id="p-s",
        entry_id="p-e",
        seq=0,
        parent_hashes=[],
        created_at_utc=1_700_000_001,
    )
    amb_primary = _sign_row(
        env["la_signer"],
        agent_id="agent-z",
        session_id="z-s",
        entry_id="z-e",
        seq=0,
        parent_hashes=[amb_w1["entry_sha256"]],
        witnessed_peer={"session_id": "p-s", "entry_id": "p-e", "tip_hash": amb_w1["entry_sha256"]},
    )
    amb_path = tmp_path / "amb.jsonl"
    _write_jsonl(amb_path, [amb_w1, amb_w2, amb_primary])
    rep_amb, rc_amb = verify_jsonl_ledger(
        jsonl_path=amb_path, trust_bundle_path=trust_path, agent_id="agent-z"
    )
    assert rc_amb == 1
    assert any(
        "ambiguous peer witness entry" in str(w.get("reason")) for w in rep_amb["witness_checks"]
    )

    # Disambiguating with --witness-agent-id agent-x passes
    rep_dis, rc_dis = verify_jsonl_ledger(
        jsonl_path=amb_path,
        trust_bundle_path=trust_path,
        agent_id="agent-z",
        witness_agent_ids=["agent-x"],
    )
    assert rc_dis == 0 and rep_dis["merkle_verified"] is True


def test_gate2_regression_suite_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _make_env()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(env["trust_json"], encoding="utf-8")

    # 1. Missing psycopg raises DevtoolsUsageError (exit 2 at CLI layer)
    monkeypatch.setenv("KEST_MISSING_PG_DSN", "postgresql://u:p@127.0.0.1:5432/db")
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(DevtoolsUsageError, match="psycopg|postgres"):
        verify_postgres_ledger(
            pg_dsn_env="KEST_MISSING_PG_DSN", schema="kest", trust_bundle_path=trust_path
        )
    monkeypatch.undo()

    # 2. Non-regular/directory input rejected with DevtoolsUsageError
    with pytest.raises(DevtoolsUsageError):
        verify_jsonl_ledger(jsonl_path=tmp_path, trust_bundle_path=trust_path)

    # 3. Forged JWS row at early sort key must NOT poison partition_signers for later valid sessions
    valid_a0 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="s-ok",
        entry_id="e-ok-0",
        seq=0,
        parent_hashes=[],
    )
    forged_payload = {
        "schema_version": "2.0",
        "issuer_id": "forged-issuer",
        "kid": "forged-kid",
        "entry_id": "e-forg-0",
        "session_id": "0000-forged",
        "scope_id": "root",
        "seq": 0,
        "parent_hashes": [],
        "event_kind": "ALLOW",
        "action_kind": "ToolCall",
        "denial_code": None,
        "tool_id": "read_pub",
        "zone_id": None,
        "bundle_epoch": 1,
        "manifest_digest": "m" * 64,
        "enforcement_mode": "enforce",
        "matched_cedar_rule_ids": [],
        "payload_sha256": "p" * 64,
        "created_at_utc": 1_700_000_000,
    }
    forged_jws = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        "lb",
        "EdDSA",
        env["lb_signer"].private_pkcs8_pem,
        json.dumps(forged_payload),
    )
    # Tamper signature bytes so Rust fails signature verification
    hp, pp, _sp = forged_jws.split(".")
    bad_sig_jws = f"{hp}.{pp}.AAAA"
    forged_row = {
        "entry_id": "e-forg-0",
        "agent_id": "agent-a",
        "session_id": "0000-forged",
        "seq": 0,
        "parent_hashes_json": "[]",
        "event_kind": "ALLOW",
        "denial_code": None,
        "entry_sha256": hashlib.sha256(bad_sig_jws.encode("utf-8")).hexdigest(),
        "jws_compact": bad_sig_jws,
        "created_at_utc": 1_700_000_000,
    }
    forg_path = tmp_path / "forged.jsonl"
    _write_jsonl(forg_path, [forged_row, valid_a0])
    rep_forg, rc_forg = verify_jsonl_ledger(jsonl_path=forg_path, trust_bundle_path=trust_path)
    assert rc_forg == 1
    assert not any(
        "inconsistent issuer_id/kid" in str(f.get("reason")) for f in rep_forg["failures"]
    )

    # 4. Mixed issuer_id/kid session fails verify, does NOT satisfy reverse witness_checks, and fails explain
    mixed_b0 = _sign_row(
        env["lb_signer"],
        agent_id="agent-a",
        session_id="s-mix",
        entry_id="e-mix-0",
        seq=0,
        parent_hashes=[],
    )
    mix_path = tmp_path / "mixed.jsonl"
    _write_jsonl(mix_path, [mixed_b0, valid_a0])
    rev_w = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="s-w",
        entry_id="e-w-0",
        seq=0,
        parent_hashes=[valid_a0["entry_sha256"]],
        witnessed_peer={
            "session_id": "s-ok",
            "entry_id": "e-ok-0",
            "tip_hash": valid_a0["entry_sha256"],
        },
    )
    rev_w_path = tmp_path / "rev_w.jsonl"
    _write_jsonl(rev_w_path, [rev_w])
    rep_mix, rc_mix = verify_jsonl_ledger(
        jsonl_path=mix_path, trust_bundle_path=trust_path, witness_jsonl_paths=[rev_w_path]
    )
    assert rc_mix == 1
    assert any("inconsistent issuer_id/kid" in str(f.get("reason")) for f in rep_mix["failures"])
    assert not any(
        w.get("witnessed_entry_id") == "e-ok-0" and w.get("verified") is True
        for w in rep_mix["witness_checks"]
    )
    _, rc_exp_mix = explain_jsonl_session(
        jsonl_path=mix_path, session_id="s-mix", trust_bundle_path=trust_path
    )
    # Mixed second row in same session fails explain
    mixed_pair = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="s-mix",
        entry_id="e-mix-1",
        seq=1,
        parent_hashes=[mixed_b0["entry_sha256"]],
    )
    mix_sess_path = tmp_path / "mixed_sess.jsonl"
    _write_jsonl(mix_sess_path, [mixed_b0, mixed_pair])
    _, rc_exp_mix = explain_jsonl_session(
        jsonl_path=mix_sess_path, session_id="s-mix", trust_bundle_path=trust_path
    )
    assert rc_exp_mix == 1

    # 5. Active-head checks: null/empty/mismatch root_hash, orphan, extra row, tip_hash, and handoff_heads
    ok_ledger = tmp_path / "ok_ledger.jsonl"
    _write_jsonl(ok_ledger, [valid_a0])
    for bad_label, st_rows, hoff_rows in (
        (
            "null_root",
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-ok",
                    "next_seq": 1,
                    "tip_hash": valid_a0["entry_sha256"],
                    "expires_at_utc": 1_800_000_000,
                    "root_hash": None,
                }
            ],
            [],
        ),
        (
            "empty_root",
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-ok",
                    "next_seq": 1,
                    "tip_hash": valid_a0["entry_sha256"],
                    "expires_at_utc": 1_800_000_000,
                    "root_hash": "",
                }
            ],
            [],
        ),
        (
            "orphan_state",
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-missing",
                    "next_seq": 1,
                    "tip_hash": "a" * 64,
                    "expires_at_utc": 1_800_000_000,
                    "root_hash": "a" * 64,
                }
            ],
            [],
        ),
        (
            "extra_row",
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-ok",
                    "next_seq": 0,
                    "tip_hash": valid_a0["entry_sha256"],
                    "expires_at_utc": 1_800_000_000,
                    "root_hash": valid_a0["entry_sha256"],
                }
            ],
            [],
        ),
        (
            "bad_tip",
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-ok",
                    "next_seq": 1,
                    "tip_hash": "f" * 64,
                    "expires_at_utc": 1_800_000_000,
                    "root_hash": valid_a0["entry_sha256"],
                }
            ],
            [],
        ),
        (
            "bad_handoff_head",
            [],
            [
                {
                    "agent_id": "agent-a",
                    "session_id": "s-ok",
                    "root_hash": valid_a0["entry_sha256"],
                    "next_seq": 1,
                    "tip_hash": "0" * 64,
                    "expires_at_utc": 1_800_000_000,
                }
            ],
        ),
    ):
        sp = tmp_path / f"st_{bad_label}.jsonl"
        hp_file = tmp_path / f"hoff_{bad_label}.jsonl"
        _write_jsonl(sp, st_rows)
        _write_jsonl(hp_file, hoff_rows)
        rep_ah, rc_ah = verify_jsonl_ledger(
            jsonl_path=ok_ledger,
            trust_bundle_path=trust_path,
            session_state_jsonl_path=sp,
            unpersisted_heads_jsonl_path=hp_file if hoff_rows else None,
        )
        assert rc_ah == 1 and rep_ah["merkle_verified"] is False, bad_label

    # 6. --session-id with multi-session witness produces zero false reverse-witness failures;
    #    --until sets completeness_scope=intra_session_only
    extra_primary = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="s-other",
        entry_id="e-other-0",
        seq=0,
        parent_hashes=[],
    )
    extra_w = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="s-w-other",
        entry_id="e-wo-0",
        seq=0,
        parent_hashes=[extra_primary["entry_sha256"]],
        witnessed_peer={
            "session_id": "s-other",
            "entry_id": "e-other-0",
            "tip_hash": extra_primary["entry_sha256"],
        },
    )
    multi_w = tmp_path / "multi_w.jsonl"
    _write_jsonl(multi_w, [rev_w, extra_w])
    multi_p = tmp_path / "multi_p.jsonl"
    _write_jsonl(multi_p, [valid_a0, extra_primary])
    rep_scoped, rc_scoped = verify_jsonl_ledger(
        jsonl_path=multi_p,
        trust_bundle_path=trust_path,
        session_id="s-ok",
        witness_jsonl_paths=[multi_w],
    )
    assert rc_scoped == 0 and rep_scoped["merkle_verified"] is True, rep_scoped
    rep_until, rc_until = verify_jsonl_ledger(
        jsonl_path=multi_p, trust_bundle_path=trust_path, until=1_700_000_000
    )
    assert rc_until == 0 and rep_until["completeness_scope"] == "intra_session_only"

    # 7. explain --jsonl rejects missing explain-required state keys, unsorted JSONL, and bool seq
    partial_state = tmp_path / "partial_state.jsonl"
    _write_jsonl(
        partial_state,
        [
            {
                "agent_id": "agent-a",
                "session_id": "s-ok",
                "next_seq": 1,
                "tip_hash": valid_a0["entry_sha256"],
                "expires_at_utc": 1_800_000_000,
                "root_hash": valid_a0["entry_sha256"],
            }
        ],
    )
    with pytest.raises(DevtoolsUsageError, match="Missing required keys"):
        explain_jsonl_session(
            jsonl_path=ok_ledger,
            session_id="s-ok",
            trust_bundle_path=trust_path,
            session_state_jsonl_path=partial_state,
        )
    unsorted_exp = tmp_path / "unsorted_exp.jsonl"
    _write_jsonl(unsorted_exp, [extra_primary, valid_a0])
    with pytest.raises(DevtoolsUsageError, match="Unsorted JSONL"):
        explain_jsonl_session(
            jsonl_path=unsorted_exp, session_id="s-ok", trust_bundle_path=trust_path
        )
    bool_exp = tmp_path / "bool_exp.jsonl"
    bad_b = dict(valid_a0)
    bad_b["seq"] = True
    _write_jsonl(bool_exp, [bad_b])
    with pytest.raises(DevtoolsUsageError, match="strict integer"):
        explain_jsonl_session(jsonl_path=bool_exp, session_id="s-ok", trust_bundle_path=trust_path)

    # 8. Cross-mode SQLite primary + witness JSONL: ambiguity failure, disambiguation, and unsorted rejection
    db_path = tmp_path / "primary.db"
    with sqlite3.connect(db_path) as sconn:
        sconn.execute(
            "CREATE TABLE ledger_entries ("
            "entry_id TEXT, session_id TEXT, seq INTEGER, parent_hashes_json TEXT, "
            "event_kind TEXT, denial_code TEXT, entry_sha256 TEXT, jws_compact TEXT, "
            "created_at_utc INTEGER)"
        )
        sconn.execute(
            "INSERT INTO ledger_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                valid_a0["entry_id"],
                valid_a0["session_id"],
                valid_a0["seq"],
                valid_a0["parent_hashes_json"],
                valid_a0["event_kind"],
                valid_a0["denial_code"],
                valid_a0["entry_sha256"],
                valid_a0["jws_compact"],
                valid_a0["created_at_utc"],
            ),
        )
    with pytest.raises(DevtoolsUsageError, match="Unsorted JSONL"):
        verify_ledger_files(
            ledger_path=db_path, trust_bundle_path=trust_path, witness_jsonl_paths=[unsorted_exp]
        )
    amb_w1 = _sign_row(
        env["la_signer"],
        agent_id="agent-x",
        session_id="p-s",
        entry_id="p-e",
        seq=0,
        parent_hashes=[],
    )
    amb_w2 = _sign_row(
        env["lb_signer"],
        agent_id="agent-y",
        session_id="p-s",
        entry_id="p-e",
        seq=0,
        parent_hashes=[],
        created_at_utc=1_700_000_001,
    )
    cm_primary = _sign_row(
        env["la_signer"],
        agent_id="agent-z",
        session_id="z-s",
        entry_id="z-e",
        seq=0,
        parent_hashes=[amb_w1["entry_sha256"]],
        witnessed_peer={"session_id": "p-s", "entry_id": "p-e", "tip_hash": amb_w1["entry_sha256"]},
    )
    cm_db = tmp_path / "cm_primary.db"
    with sqlite3.connect(cm_db) as sconn:
        sconn.execute(
            "CREATE TABLE ledger_entries ("
            "entry_id TEXT, session_id TEXT, seq INTEGER, parent_hashes_json TEXT, "
            "event_kind TEXT, denial_code TEXT, entry_sha256 TEXT, jws_compact TEXT, "
            "created_at_utc INTEGER)"
        )
        sconn.execute(
            "INSERT INTO ledger_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cm_primary["entry_id"],
                cm_primary["session_id"],
                cm_primary["seq"],
                cm_primary["parent_hashes_json"],
                cm_primary["event_kind"],
                cm_primary["denial_code"],
                cm_primary["entry_sha256"],
                cm_primary["jws_compact"],
                cm_primary["created_at_utc"],
            ),
        )
    cm_w = tmp_path / "cm_witness.jsonl"
    _write_jsonl(cm_w, [amb_w1, amb_w2])
    rep_cm_amb, rc_cm_amb = verify_ledger_files(
        ledger_path=cm_db, trust_bundle_path=trust_path, witness_jsonl_paths=[cm_w]
    )
    assert rc_cm_amb == 1
    assert any(
        "ambiguous peer witness entry" in str(w.get("reason")) for w in rep_cm_amb["witness_checks"]
    )
    rep_cm_ok, rc_cm_ok = verify_ledger_files(
        ledger_path=cm_db,
        trust_bundle_path=trust_path,
        witness_jsonl_paths=[cm_w],
        witness_agent_ids=["agent-x"],
    )
    assert rc_cm_ok == 0 and rep_cm_ok["merkle_verified"] is True

    # 9. Co-resident truncated witness session under --agent-id (without --witness-agent-id) fails
    co_a0 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="co-s",
        entry_id="co-0",
        seq=0,
        parent_hashes=[],
    )
    co_a1 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="co-s",
        entry_id="co-1",
        seq=1,
        parent_hashes=[co_a0["entry_sha256"]],
    )
    co_b0 = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="co-s",
        entry_id="cob-0",
        seq=0,
        parent_hashes=[co_a1["entry_sha256"]],
        witnessed_peer={
            "session_id": "co-s",
            "entry_id": "co-1",
            "tip_hash": co_a1["entry_sha256"],
        },
    )
    co_trunc = tmp_path / "co_trunc.jsonl"
    _write_jsonl(co_trunc, [co_a1, co_b0])
    rep_cot, rc_cot = verify_jsonl_ledger(
        jsonl_path=co_trunc, trust_bundle_path=trust_path, agent_id="agent-b"
    )
    assert rc_cot == 1 and rep_cot["merkle_verified"] is False

    # 10. MAJOR-3 regression: 3-agent non-alphabetical co-resident handoff chain
    #     (agent-1 -> agent-3 -> agent-2) verifies with 1 Rust call per session.
    c1 = _sign_row(
        env["la_signer"],
        agent_id="agent-1",
        session_id="chain3",
        entry_id="c1-0",
        seq=0,
        parent_hashes=[],
    )
    c3_in = _sign_row(
        env["lb_signer"],
        agent_id="agent-3",
        session_id="chain3",
        entry_id="c3-0",
        seq=0,
        parent_hashes=[c1["entry_sha256"]],
        witnessed_peer={"session_id": "chain3", "entry_id": "c1-0", "tip_hash": c1["entry_sha256"]},
    )
    c3_out = _sign_row(
        env["lb_signer"],
        agent_id="agent-3",
        session_id="chain3",
        entry_id="c3-1",
        seq=1,
        parent_hashes=[c3_in["entry_sha256"]],
    )
    c2_in = _sign_row(
        env["la_signer"],
        agent_id="agent-2",
        session_id="chain3",
        entry_id="c2-0",
        seq=0,
        parent_hashes=[c3_out["entry_sha256"]],
        witnessed_peer={
            "session_id": "chain3",
            "entry_id": "c3-1",
            "tip_hash": c3_out["entry_sha256"],
        },
    )
    chain3_path = tmp_path / "chain3.jsonl"
    _write_jsonl(chain3_path, [c1, c2_in, c3_in, c3_out])
    real_verify = kest_kernel.verify_ledger_chain
    session_calls = 0

    def _count_verify(tb: str, prim: list[str], wits: list[list[str]], **kw: Any) -> str:
        nonlocal session_calls
        if prim:
            session_calls += 1
        return real_verify(tb, prim, wits, **kw)

    monkeypatch.setattr(kest_kernel, "verify_ledger_chain", _count_verify)
    rep_c3, rc_c3 = verify_jsonl_ledger(jsonl_path=chain3_path, trust_bundle_path=trust_path)
    monkeypatch.undo()
    assert rc_c3 == 0 and rep_c3["merkle_verified"] is True, rep_c3
    assert session_calls == 3

    # 11. MAJOR-2 regression: cross-source witness collision (same schema & agent_id, different SHA)
    #     must trigger ambiguity failure instead of silently overwriting.
    from kest_devtools.verify import _verify_partitioned_stream

    class _FakeCursor:
        def __init__(self, rows: list[tuple[Any, ...]]) -> None:
            self._rows = rows
            self.itersize = 2000

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def execute(self, _q: Any, _p: Any) -> None:
            return None

        def fetchall(self) -> list[tuple[Any, ...]]:
            return list(self._rows)

        def __iter__(self) -> Any:
            return iter(self._rows)

    class _FakeSql:
        class SQL:
            def __init__(self, s: str) -> None:
                self.s = s

            def __add__(self, other: Any) -> _FakeSql.SQL:
                return _FakeSql.SQL(self.s + other.s)

            def format(self, *args: Any) -> _FakeSql.SQL:
                return self

            def join(self, parts: Any) -> _FakeSql.SQL:
                return self

        class Identifier:
            def __init__(self, s: str) -> None:
                self.s = s

    class _FakePsycopg:
        sql = _FakeSql

    def _to_pg_tuple(r: dict[str, Any]) -> tuple[Any, ...]:
        return (
            r["entry_id"],
            r["agent_id"],
            r["session_id"],
            r["seq"],
            r["parent_hashes_json"],
            r["event_kind"],
            r["denial_code"],
            r["entry_sha256"],
            r["jws_compact"],
            r["created_at_utc"],
        )

    class _FakeConn:
        def __init__(self, rows: list[dict[str, Any]]) -> None:
            self._rows = [_to_pg_tuple(r) for r in rows]

        def cursor(self, name: str | None = None) -> _FakeCursor:
            return _FakeCursor(self._rows)

    real_parent = _sign_row(
        env["la_signer"],
        agent_id="parent-svc",
        session_id="ps",
        entry_id="pe",
        seq=0,
        parent_hashes=[],
    )
    fake_parent = _sign_row(
        env["la_signer"],
        agent_id="parent-svc",
        session_id="ps",
        entry_id="pe",
        seq=0,
        parent_hashes=[],
        created_at_utc=1_700_000_005,
    )
    child_row = _sign_row(
        env["lb_signer"],
        agent_id="child-svc",
        session_id="cs",
        entry_id="ce",
        seq=0,
        parent_hashes=[real_parent["entry_sha256"]],
        witnessed_peer={
            "session_id": "ps",
            "entry_id": "pe",
            "tip_hash": real_parent["entry_sha256"],
        },
    )
    rep_xcoll, rc_xcoll = _verify_partitioned_stream(
        trust_bundle_json=env["trust_json"],
        primary_label="pg:kest",
        primary_row_iter=iter([child_row]),
        enforce_primary_sorted=False,
        primary_witness_source_kind="pg",
        primary_witness_conn=_FakeConn([fake_parent]),
        primary_witness_schema="kest",
        witness_pg_sources=[("PARENT_DB", "kest", _FakeConn([real_parent]))],
        psycopg_mod=_FakePsycopg,
        agent_id_filter="child-svc",
    )
    assert rc_xcoll == 1
    assert any(
        "ambiguous peer witness entry" in str(w.get("reason")) for w in rep_xcoll["witness_checks"]
    )


def test_verify_mutual_cycle_valid_and_tampered() -> None:
    from kest_devtools.verify import _verify_partitioned_stream

    class _FakeCursor:
        def __init__(self, rows: list[tuple[Any, ...]]) -> None:
            self._rows = rows

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def execute(self, _q: Any, _p: Any) -> None:
            return None

        def fetchall(self) -> list[tuple[Any, ...]]:
            return list(self._rows)

        def __iter__(self) -> Any:
            return iter(self._rows)

    class _FakeSql:
        class SQL:
            def __init__(self, s: str) -> None:
                self.s = s

            def __add__(self, other: Any) -> _FakeSql.SQL:
                return _FakeSql.SQL(self.s + other.s)

            def format(self, *args: Any) -> _FakeSql.SQL:
                return self

            def join(self, parts: Any) -> _FakeSql.SQL:
                return self

        class Identifier:
            def __init__(self, s: str) -> None:
                self.s = s

    class _FakePsycopg:
        sql = _FakeSql

    class _FakeConn:
        def __init__(self, rows: list[dict[str, Any]]) -> None:
            self._rows = [
                (
                    r["entry_id"],
                    r["agent_id"],
                    r["session_id"],
                    r["seq"],
                    r["parent_hashes_json"],
                    r["event_kind"],
                    r["denial_code"],
                    r["entry_sha256"],
                    r["jws_compact"],
                    r["created_at_utc"],
                )
                for r in rows
            ]

        def cursor(self, name: str | None = None) -> _FakeCursor:
            return _FakeCursor(self._rows)

    env = _make_env()
    a0 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="cyc-s",
        entry_id="a0",
        seq=0,
        parent_hashes=[],
    )
    b0 = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="cyc-s",
        entry_id="b0",
        seq=0,
        parent_hashes=[a0["entry_sha256"]],
        witnessed_peer={"session_id": "cyc-s", "entry_id": "a0", "tip_hash": a0["entry_sha256"]},
    )
    a1 = _sign_row(
        env["la_signer"],
        agent_id="agent-a",
        session_id="cyc-s",
        entry_id="a1",
        seq=1,
        parent_hashes=[a0["entry_sha256"], b0["entry_sha256"]],
        witnessed_peer={"session_id": "cyc-s", "entry_id": "b0", "tip_hash": b0["entry_sha256"]},
        created_at_utc=1_700_000_002,
    )
    rep_ok, rc_ok = _verify_partitioned_stream(
        trust_bundle_json=env["trust_json"],
        primary_label="pg:kest",
        primary_row_iter=iter([a0, a1, b0]),
        enforce_primary_sorted=False,
        primary_witness_source_kind="pg",
        primary_witness_conn=_FakeConn([a0, b0]),
        primary_witness_schema="kest",
        psycopg_mod=_FakePsycopg,
    )
    assert rc_ok == 0, rep_ok
    assert rep_ok["merkle_verified"] is True
    assert len(rep_ok["witness_checks"]) == 2
    assert all(w["verified"] is True for w in rep_ok["witness_checks"])

    # Broken tail on agent-b (missing seq 1 -> gap at seq 2) must fail agent-a's cyclic witness too
    b2_gap = _sign_row(
        env["lb_signer"],
        agent_id="agent-b",
        session_id="cyc-s",
        entry_id="b2",
        seq=2,
        parent_hashes=[b0["entry_sha256"]],
        created_at_utc=1_700_000_003,
    )
    rep_bad, rc_bad = _verify_partitioned_stream(
        trust_bundle_json=env["trust_json"],
        primary_label="pg:kest",
        primary_row_iter=iter([a0, a1, b0, b2_gap]),
        enforce_primary_sorted=False,
        primary_witness_source_kind="pg",
        primary_witness_conn=_FakeConn([a0, b0]),
        primary_witness_schema="kest",
        psycopg_mod=_FakePsycopg,
    )
    assert rc_bad == 1
    assert rep_bad["merkle_verified"] is False
    assert any(
        w.get("verified") is False and "cyclic witness session failed" in str(w.get("reason"))
        for w in rep_bad["witness_checks"]
    )


@pytest.mark.asyncio
async def test_live_pg_readonly_verify_and_explain(
    pg_env: tuple[str, str, str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kest_runtime import PostgresCoalescedStore

    schema, _admin_dsn, runtime_dsn, verifier_dsn = pg_env
    env = _make_env()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(env["trust_json"], encoding="utf-8")
    now_utc = 1_700_000_000

    store_a = PostgresCoalescedStore.from_conninfo(
        runtime_dsn, schema=schema, agent_id="agent-a", clock_override=lambda: now_utc
    )
    store_b = PostgresCoalescedStore.from_conninfo(
        runtime_dsn, schema=schema, agent_id="agent-b", clock_override=lambda: now_utc
    )
    await store_a.initialize()
    await store_b.initialize()
    try:
        rt_a = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(store_a),
            clock=lambda: now_utc,
        )
        rt_b = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=env["lb_signer"],
            coordinator=CoalescedCommitCoordinator(store_b),
            clock=lambda: now_utc,
        )
        s_a = rt_a.new_session(f"sess-{now_utc}-{uuid.uuid4().hex}")
        async with rt_a.guard(s_a, "read_pub", {"q": 1}):
            pass
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-b", "{}")
        lin = await rt_a.handoff_out(s_a, child_scope_id="hop-b", subject_agent_id="agent-b")
        pop = await rt_a.identity_verifier.sign_pop(
            "agent-a", "agent-b", rt_a.ring.current.manifest_digest, req_sha, now_utc
        )
        s_b = await rt_b.handoff_in(
            target_aud="agent-b", request_sha256=req_sha, lineage_jws=lin, pop_jws=pop
        )
        async with rt_b.guard(s_b, "crm_a", {"doc": 1}):
            pass
    finally:
        await store_a.close()
        await store_b.close()

    monkeypatch.setenv("KEST_VERIFY_TEST_DSN", verifier_dsn)
    rep, rc = verify_postgres_ledger(
        pg_dsn_env="KEST_VERIFY_TEST_DSN", schema=schema, trust_bundle_path=trust_path
    )
    assert rc == 0 and rep["merkle_verified"] is True, rep
    assert rep["completeness_scope"] == "active_heads_checked"
    assert rep["segments_verified"] == 0 and rep["segment_chain_verified"] is None
    assert len(rep["witness_checks"]) >= 1
    assert all(w["verified"] for w in rep["witness_checks"])

    with pytest.raises(DevtoolsUsageError, match="multiple agent_id"):
        explain_postgres_session(
            pg_dsn_env="KEST_VERIFY_TEST_DSN",
            schema=schema,
            session_id=s_a.session_id,
            trust_bundle_path=trust_path,
        )
    exp_a, rc_ea = explain_postgres_session(
        pg_dsn_env="KEST_VERIFY_TEST_DSN",
        schema=schema,
        session_id=s_a.session_id,
        agent_id="agent-a",
        trust_bundle_path=trust_path,
    )
    assert rc_ea == 0 and exp_a["causal_summary"]["session_state_complete"] is True
