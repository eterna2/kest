from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_runtime.otel import KestTelemetry
from kest_runtime.session import SignerConfig
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

if sys.platform == "win32":

    def pytest_asyncio_loop_factories(config: Any, item: Any) -> dict[str, Any]:
        _ = config
        if "test_uj_pg_v22" in item.nodeid:
            return {"selector": asyncio.SelectorEventLoop}
        return {"proactor": asyncio.ProactorEventLoop}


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

CEDAR_SCHEMA_SHA256 = hashlib.sha256(CANONICAL_CEDAR_SCHEMA.encode("utf-8")).hexdigest()

MANDATORY_SPAN_ATTRIBUTES: tuple[str, ...] = (
    "kest.entry_id",
    "kest.root_hash",
    "kest.tip_hash",
    "kest.manifest_id",
    "kest.bundle_epoch",
    "kest.session_seq",
    "kest.event_kind",
    "kest.decision",
    "kest.denial_code",
    "kest.enforcement_mode",
)

DEFAULT_CEDAR_POLICIES = """
@id("org:allow-safe-reads-and-internal")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:allow-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
  !context.session.taints.contains("untrusted_input")
};

@id("org:allow-clean-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.mutation_class == "privileged_mutation" &&
  !context.session.taints.contains("untrusted_input")
};

@id("org:allow-approved-restart")
permit(
  principal == Kest::Agent::"secops-triage",
  action == Kest::Action::"ToolCall",
  resource == Kest::Tool::"restart_service"
) when {
  context.has_valid_approval == true
};

@id("org:allow-handoff")
permit(
  principal,
  action == Kest::Action::"HandoffOut",
  resource
) when {
  context.remaining_depth > 0
};
"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeClock:
    def __init__(self, initial: int = 1_700_000_000) -> None:
        self.now = initial

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> int:
        self.now += seconds
        return self.now


@dataclass
class EnterpriseKeys:
    manifest_priv: str
    manifest_pub: dict[str, Any]
    policy_priv: str
    policy_pub: dict[str, Any]
    approval_priv: str
    approval_pub: dict[str, Any]
    ledger_priv: str
    ledger_pub: dict[str, Any]
    lead_priv: str
    lead_pub: dict[str, Any]
    writer_priv: str
    writer_pub: dict[str, Any]
    reader_priv: str
    reader_pub: dict[str, Any]
    secops_priv: str
    secops_pub: dict[str, Any]
    deployer_priv: str
    deployer_pub: dict[str, Any]
    alt_deployer_priv: str
    alt_deployer_pub: dict[str, Any]
    rogue_priv: str
    rogue_pub: dict[str, Any]

    @property
    def lead_signer(self) -> SignerConfig:
        return SignerConfig(kid="lead-k1", alg="EdDSA", private_pkcs8_pem=self.lead_priv)

    @property
    def writer_signer(self) -> SignerConfig:
        return SignerConfig(kid="writer-k1", alg="EdDSA", private_pkcs8_pem=self.writer_priv)

    @property
    def reader_signer(self) -> SignerConfig:
        return SignerConfig(kid="reader-k1", alg="EdDSA", private_pkcs8_pem=self.reader_priv)

    @property
    def secops_signer(self) -> SignerConfig:
        return SignerConfig(kid="secops-k1", alg="ES256", private_pkcs8_pem=self.secops_priv)

    @property
    def deployer_signer(self) -> SignerConfig:
        return SignerConfig(kid="deployer-k1", alg="ES256", private_pkcs8_pem=self.deployer_priv)

    def ledger_signer(self, issuer_id: str = "kest-svc") -> SignerConfig:
        return SignerConfig(
            kid="l-kid",
            alg="EdDSA",
            private_pkcs8_pem=self.ledger_priv,
            issuer_id=issuer_id,
        )

    def build_trust_bundle_json(
        self,
        *,
        bundle_id: str = "org-bdd-2026-12",
        not_after: int = 2_000_000_000,
        ledger_issuer_id: str = "kest-svc",
        approval_alg: str = "ES256",
    ) -> str:
        return json.dumps(
            {
                "schema_version": "2.0",
                "bundle_id": bundle_id,
                "manifest_signers": [
                    {
                        "kid": "m-kid",
                        "alg": "EdDSA",
                        "jwk": self.manifest_pub,
                        "not_after": not_after,
                    }
                ],
                "policy_signers": [
                    {
                        "kid": "p-kid",
                        "alg": "EdDSA",
                        "jwk": self.policy_pub,
                        "not_after": not_after,
                    }
                ],
                "approval_signers": [
                    {
                        "kid": "a-kid",
                        "alg": approval_alg,
                        "jwk": self.approval_pub,
                        "not_after": not_after,
                    }
                ],
                "ledger_verifiers": [
                    {
                        "kid": "l-kid",
                        "issuer_id": ledger_issuer_id,
                        "alg": "EdDSA",
                        "jwk": self.ledger_pub,
                        "not_after": not_after,
                    }
                ],
            }
        )


def generate_enterprise_keys() -> EnterpriseKeys:
    def pair(alg: str = "EdDSA") -> tuple[str, dict[str, Any]]:
        priv, pub_json = kest_kernel.generate_keypair(alg)
        return priv, json.loads(pub_json)

    m_priv, m_pub = pair("EdDSA")
    p_priv, p_pub = pair("EdDSA")
    a_priv, a_pub = pair("ES256")
    l_priv, l_pub = pair("EdDSA")
    lead_priv, lead_pub = pair("EdDSA")
    w_priv, w_pub = pair("EdDSA")
    r_priv, r_pub = pair("EdDSA")
    sec_priv, sec_pub = pair("ES256")
    dep_priv, dep_pub = pair("ES256")
    adep_priv, adep_pub = pair("EdDSA")
    rogue_priv, rogue_pub = pair("EdDSA")
    return EnterpriseKeys(
        manifest_priv=m_priv,
        manifest_pub=m_pub,
        policy_priv=p_priv,
        policy_pub=p_pub,
        approval_priv=a_priv,
        approval_pub=a_pub,
        ledger_priv=l_priv,
        ledger_pub=l_pub,
        lead_priv=lead_priv,
        lead_pub=lead_pub,
        writer_priv=w_priv,
        writer_pub=w_pub,
        reader_priv=r_priv,
        reader_pub=r_pub,
        secops_priv=sec_priv,
        secops_pub=sec_pub,
        deployer_priv=dep_priv,
        deployer_pub=dep_pub,
        alt_deployer_priv=adep_priv,
        alt_deployer_pub=adep_pub,
        rogue_priv=rogue_priv,
        rogue_pub=rogue_pub,
    )


def default_quarantine_schemas(*, include_unsafe: bool = False) -> dict[str, Any]:
    schemas: dict[str, Any] = {
        "filing_summary_v1": {
            "type": "object",
            "additionalProperties": False,
            "required": ["sentiment", "fiscal_year", "ticker"],
            "properties": {
                "sentiment": {"type": "string", "enum": ["NEGATIVE", "NEUTRAL", "POSITIVE"]},
                "fiscal_year": {"type": "integer", "minimum": 2000, "maximum": 2100},
                "ticker": {"type": "string", "pattern": "^[A-Z]{1,10}$"},
            },
        }
    }
    if include_unsafe:
        schemas["unsafe_free_text"] = {
            "type": "object",
            "additionalProperties": False,
            "required": ["summary"],
            "properties": {"summary": {"type": "string"}},
        }
    return schemas


def build_manifest_dict(
    keys: EnterpriseKeys,
    *,
    bundle_epoch: int = 12,
    revocation_epoch: int = 10,
    exp: int = 1_800_000_000,
    enforcement_mode: str = "enforce",
    shadow_expires_at: int | None = None,
    allow_ephemeral_children: bool = False,
    require_quarantined_return: bool = False,
    include_unsafe_schema: bool = False,
    crm_max_response_bytes: int = 8192,
    crm_require_precall_scope: bool = False,
    http_allow_private_egress: bool = False,
    deployer_revoked: bool = False,
) -> dict[str, Any]:
    not_after = 1_800_000_000
    deployer_identities = (
        [
            {
                "kid": "deployer-k2",
                "alg": "EdDSA",
                "jwk": keys.alt_deployer_pub,
                "not_after": not_after,
            }
        ]
        if deployer_revoked
        else [
            {
                "kid": "deployer-k1",
                "alg": "ES256",
                "jwk": keys.deployer_pub,
                "not_after": not_after,
            }
        ]
    )
    return {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": exp,
        "coi_groups": {"clients": ["Client_A", "Client_B", "Client_C"]},
        "quarantine_schemas": default_quarantine_schemas(include_unsafe=include_unsafe_schema),
        "tool_registry": {
            "read_email": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_external_filing": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_public_feed": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_client_a_memo": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "read_client_b_memo": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_B"},
            },
            "write_internal_draft": {
                "sensitivity": "sensitive",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "crm_search": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "max_response_bytes": crm_max_response_bytes,
                "zone_mode": {
                    "kind": "two_phase",
                    "request_arg_pointer": "/account_id",
                    "require_precall_scope": crm_require_precall_scope,
                    "pointer": "/records/*/account_id",
                    "zone_map": {"client_a_001": "Client_A", "client_b_001": "Client_B"},
                    "max_response_bytes": crm_max_response_bytes,
                },
            },
            "send_email": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "http_get": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "implicit_egress",
                "mutation_class": "none",
                "allow_private_egress": http_allow_private_egress,
                "max_response_bytes": 4096,
                "zone_mode": {"kind": "none"},
            },
            "render_markdown": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "implicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "pagerduty_internal": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_external_pr": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_logs": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "write_incident_note": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "grant_iam_role": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "zone_mode": {"kind": "none"},
            },
            "rotate_prod_secret": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "zone_mode": {"kind": "none"},
            },
            "merge_pr": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "zone_mode": {"kind": "none"},
            },
            "restart_service": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "zone_mode": {"kind": "none"},
            },
            "read_runbook": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "allow_private_egress": http_allow_private_egress,
                "max_response_bytes": 4096,
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "research-lead": {
                "identities": [
                    {"kid": "lead-k1", "alg": "EdDSA", "jwk": keys.lead_pub, "not_after": not_after}
                ],
                "enforcement_mode": enforcement_mode,
                "shadow_expires_at": shadow_expires_at,
                "allowed_tools": [
                    "read_email",
                    "read_external_filing",
                    "read_public_feed",
                    "read_client_a_memo",
                    "read_client_b_memo",
                    "write_internal_draft",
                    "crm_search",
                    "send_email",
                    "http_get",
                    "render_markdown",
                ],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none", "implicit_egress", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["filing_summary_v1"],
                "require_quarantined_return": require_quarantined_return,
                "allow_ephemeral_children": allow_ephemeral_children,
                "max_depth": 1,
                "max_quarantined_returns_per_session": 8,
                "max_quarantined_return_bytes": 4096,
            },
            "research-writer": {
                "identities": [
                    {
                        "kid": "writer-k1",
                        "alg": "EdDSA",
                        "jwk": keys.writer_pub,
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": [
                    "read_email",
                    "read_client_a_memo",
                    "send_email",
                    "write_internal_draft",
                ],
                "allowed_zones": ["Client_A", "Client_B", "Client_C"],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["filing_summary_v1"],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            },
            "filing-reader": {
                "identities": [
                    {
                        "kid": "reader-k1",
                        "alg": "EdDSA",
                        "jwk": keys.reader_pub,
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["read_external_filing", "crm_search"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["filing_summary_v1"],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "secops-triage": {
                "identities": [
                    {
                        "kid": "secops-k1",
                        "alg": "ES256",
                        "jwk": keys.secops_pub,
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": enforcement_mode,
                "shadow_expires_at": shadow_expires_at,
                "allowed_tools": [
                    "pagerduty_internal",
                    "read_external_pr",
                    "read_logs",
                    "write_incident_note",
                    "grant_iam_role",
                    "rotate_prod_secret",
                    "merge_pr",
                    "restart_service",
                    "read_runbook",
                    "http_get",
                ],
                "allowed_zones": ["Client_A"],
                "allowed_egress_classes": ["none", "implicit_egress", "explicit_egress"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            },
            "secops-deployer": {
                "identities": deployer_identities,
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["read_logs", "restart_service", "write_incident_note"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
        },
    }


def sign_bundles(
    keys: EnterpriseKeys,
    manifest_dict: dict[str, Any],
    *,
    cedar_policies: str = DEFAULT_CEDAR_POLICIES,
    policy_exp: int | None = None,
) -> tuple[str, str]:
    manifest_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws",
        "m-kid",
        "EdDSA",
        keys.manifest_priv,
        json.dumps(manifest_dict),
    )
    policy_payload = {
        "schema_version": "2.0",
        "bundle_epoch": manifest_dict["bundle_epoch"],
        "revocation_epoch": manifest_dict["revocation_epoch"],
        "exp": policy_exp if policy_exp is not None else manifest_dict["exp"],
        "cedar_schema_sha256": CEDAR_SCHEMA_SHA256,
        "cedar_policies": cedar_policies,
    }
    policy_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws",
        "p-kid",
        "EdDSA",
        keys.policy_priv,
        json.dumps(policy_payload),
    )
    return manifest_jws, policy_jws


def sign_approval_receipt(
    keys: EnterpriseKeys,
    *,
    session_id: str,
    agent_id: str,
    tool_id: str,
    args: dict[str, Any],
    jti: str,
    iat: int = 1_700_000_000,
    exp: int = 1_700_000_600,
    kid: str = "a-kid",
    alg: str = "ES256",
    private_pem: str | None = None,
) -> str:
    args_sha = sha256_hex(kest_kernel.canonicalize_jcs(json.dumps(args)))
    return kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws",
        kid,
        alg,
        private_pem if private_pem is not None else keys.approval_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": kid,
                "session_id": session_id,
                "agent_id": agent_id,
                "tool_id": tool_id,
                "args_sha256": args_sha,
                "iat": iat,
                "exp": exp,
                "jti": jti,
            }
        ),
    )


@dataclass
class MockSideEffectTracker:
    calls: list[dict[str, Any]] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.calls)

    def record(self, kind: str, **details: Any) -> None:
        self.calls.append({"kind": kind, **details})


@dataclass
class TelemetryCapture:
    span_exporter: InMemorySpanExporter
    metric_reader: InMemoryMetricReader
    tracer_provider: TracerProvider
    meter_provider: MeterProvider
    telemetry: KestTelemetry

    @property
    def spans(self) -> tuple[ReadableSpan, ...]:
        return tuple(self.span_exporter.get_finished_spans())

    def shutdown(self) -> None:
        self.tracer_provider.shutdown()
        self.meter_provider.shutdown()


def make_telemetry_capture() -> TelemetryCapture:
    exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(exporter))
    metric_reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[metric_reader])
    telemetry = KestTelemetry(tracer_provider=tracer_provider, meter_provider=meter_provider)
    return TelemetryCapture(
        span_exporter=exporter,
        metric_reader=metric_reader,
        tracer_provider=tracer_provider,
        meter_provider=meter_provider,
        telemetry=telemetry,
    )


def verify_sqlite_ledger(
    db_path: Path,
    trust_bundle_json: str,
    *,
    witness_entries_list: list[list[str]] | None = None,
    forbidden_substrings: tuple[str, ...] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT entry_id, session_id, seq, event_kind, denial_code, entry_sha256, jws_compact "
            "FROM ledger_entries ORDER BY session_id, seq"
        ).fetchall()
    finally:
        conn.close()

    jws_list = [row[6] for row in rows]
    report = json.loads(
        kest_kernel.verify_ledger_chain(
            trust_bundle_json,
            jws_list,
            witness_entries_list or [],
        )
    )
    assert report["merkle_verified"] is True, f"Ledger verification failed: {report}"

    if forbidden_substrings:
        raw_db_bytes = db_path.read_bytes().decode("utf-8", errors="ignore")
        wal_path = db_path.with_name(db_path.name + "-wal")
        raw_wal_bytes = (
            wal_path.read_bytes().decode("utf-8", errors="ignore") if wal_path.exists() else ""
        )
        for jws in jws_list:
            decoded_payload = ""
            parts = jws.split(".")
            if len(parts) == 3:
                pad = "=" * ((4 - len(parts[1]) % 4) % 4)
                try:
                    decoded_payload = base64.urlsafe_b64decode(
                        (parts[1] + pad).encode("ascii")
                    ).decode("utf-8", errors="ignore")
                except ValueError:
                    decoded_payload = ""
            for canary in forbidden_substrings:
                assert canary not in jws
                assert canary not in decoded_payload
                assert canary not in raw_db_bytes
                assert canary not in raw_wal_bytes

    records = [
        {
            "entry_id": row[0],
            "session_id": row[1],
            "seq": row[2],
            "event_kind": row[3],
            "denial_code": row[4],
            "entry_sha256": row[5],
            "jws_compact": row[6],
        }
        for row in rows
    ]
    return report, records


def assert_five_surfaces_deny(
    *,
    llm_output: str,
    error: Any,
    expected_code: kest_kernel.DenialCode,
    telemetry: TelemetryCapture,
    db_path: Path,
    trust_bundle_json: str,
    side_effects: MockSideEffectTracker,
    expected_side_effects: int,
    forbidden_leaks: tuple[str, ...] = (),
    forbidden_db_substrings: tuple[str, ...] = (),
    witness_entries_list: list[list[str]] | None = None,
) -> None:
    # (S1) LLM output is opaque CAPABILITY_UNAVAILABLE with zero zone/policy/canary leaks
    assert llm_output == "CAPABILITY_UNAVAILABLE"
    for leak in forbidden_leaks:
        assert leak not in llm_output

    # (S2) Typed caller error carries DenialCode, entry_id, trace_id
    assert error.code == expected_code
    assert isinstance(error.entry_id, str) and len(error.entry_id) > 0
    assert isinstance(error.trace_id, str) and len(error.trace_id) == 32

    # (S3) OTel span records all 11 mandatory attributes + matching trace_id
    matching = [
        s for s in telemetry.spans if (s.attributes or {}).get("kest.entry_id") == error.entry_id
    ]
    assert matching, f"Missing OTel span for entry_id={error.entry_id}"
    span = matching[-1]
    attrs = dict(span.attributes or {})
    for key in MANDATORY_SPAN_ATTRIBUTES:
        assert key in attrs, f"Missing mandatory OTel span attribute {key}"
    assert attrs["kest.denial_code"] == expected_code.value
    span_ctx = span.get_span_context()
    assert span_ctx is not None
    assert span_ctx.trace_id != 0 and span_ctx.span_id != 0
    assert f"{span_ctx.trace_id:032x}" == error.trace_id

    # (S4) Signed SQLite WAL ledger verifies offline with zero canary leaks
    _, records = verify_sqlite_ledger(
        db_path,
        trust_bundle_json,
        witness_entries_list=witness_entries_list,
        forbidden_substrings=forbidden_db_substrings,
    )
    assert any(
        r["entry_id"] == error.entry_id and r["denial_code"] == expected_code.value for r in records
    )

    # (S5) Exact external side-effect count
    assert side_effects.count == expected_side_effects


def assert_five_surfaces_allow(
    *,
    llm_output: str,
    telemetry: TelemetryCapture,
    db_path: Path,
    trust_bundle_json: str,
    side_effects: MockSideEffectTracker,
    expected_side_effects: int,
    expected_decision: str = "Allow",
    expected_denial_code: str = "",
    witness_entries_list: list[list[str]] | None = None,
) -> list[dict[str, Any]]:
    assert llm_output != "CAPABILITY_UNAVAILABLE"
    assert len(telemetry.spans) > 0
    matching_spans = [
        s
        for s in telemetry.spans
        if (s.attributes or {}).get("kest.decision") == expected_decision
        and (s.attributes or {}).get("kest.denial_code") == expected_denial_code
    ]
    assert matching_spans, (
        f"Expected span with decision={expected_decision!r}, denial_code={expected_denial_code!r}"
    )
    last_span = matching_spans[-1]
    attrs = dict(last_span.attributes or {})
    for key in MANDATORY_SPAN_ATTRIBUTES:
        assert key in attrs, f"Missing mandatory OTel span attribute {key}"
    span_ctx = last_span.get_span_context()
    assert span_ctx is not None and span_ctx.trace_id != 0 and span_ctx.span_id != 0

    _, records = verify_sqlite_ledger(
        db_path,
        trust_bundle_json,
        witness_entries_list=witness_entries_list,
    )
    assert len(records) > 0
    assert side_effects.count == expected_side_effects
    return records


@pytest.fixture
def keys() -> EnterpriseKeys:
    return generate_enterprise_keys()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(1_700_000_000)


@pytest.fixture
def telemetry_capture() -> Any:
    cap = make_telemetry_capture()
    yield cap
    cap.shutdown()
