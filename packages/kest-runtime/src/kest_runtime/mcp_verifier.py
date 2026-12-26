from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import kest_kernel
from kest_kernel import CompiledBundle, DenialCode

from kest_runtime._buffer import _ResponseBufferBudget
from kest_runtime._mcp_wire import (
    CANONICAL_MCP_DENIAL_RESULT_JSON,
    attach_mcp_receipt,
    build_denial_call_tool_result,
    normalize_mcp_result,
    serialize_mcp_result_envelope,
)
from kest_runtime.coordinator import BundleMetadata, parse_bundle_metadata
from kest_runtime.errors import KestDeniedError, parse_kernel_value_error
from kest_runtime.otel import KestTelemetry
from kest_runtime.runtime import BundleRing
from kest_runtime.session import SignerConfig
from kest_runtime.stores._engine import _extract_unverified_jws_payload, genesis_tip_hash

_CANONICAL_DENIAL_SHA256 = hashlib.sha256(
    CANONICAL_MCP_DENIAL_RESULT_JSON.encode("utf-8")
).hexdigest()


class StatelessMcpVerifier:
    """Zero-DB Option A MCP verifier enforcing read-only, non-egressing tools."""

    def __init__(
        self,
        *,
        ring: BundleRing,
        agent_id: str,
        workload_signer: SignerConfig,
        clock: Callable[[], int] | None = None,
        max_concurrent_response_buffer_bytes: int = 33_554_432,
        telemetry: KestTelemetry | None = None,
    ) -> None:
        self._require_stateless_charter(ring.current, agent_id)
        self.ring = ring
        self.agent_id = agent_id
        self.workload_signer = workload_signer
        self.clock = clock or (lambda: int(time.time()))
        self._buffer_budget = _ResponseBufferBudget(max_concurrent_response_buffer_bytes)
        self.telemetry = telemetry or KestTelemetry()

    @staticmethod
    def _require_stateless_charter(bundle: CompiledBundle, agent_id: str) -> None:
        try:
            mode = bundle.agent_store_mode(agent_id)
        except ValueError as exc:
            code, msg = parse_kernel_value_error(exc)
            raise KestDeniedError(code, "", "0" * 32, msg) from exc
        if mode != "stateless_verifier":
            raise KestDeniedError(
                DenialCode.STATELESS_STORE_REQUIRED,
                "",
                "0" * 32,
                f"agent '{agent_id}' declares store_mode='{mode}', expected 'stateless_verifier'",
            )

    @classmethod
    def from_bundle(
        cls,
        trust_bundle_json: str,
        manifest_jws: str,
        policy_jws: str,
        agent_id: str,
        workload_signer: SignerConfig,
        *,
        previous_manifest_jws: str | None = None,
        previous_policy_jws: str | None = None,
        clock: Callable[[], int] | None = None,
        max_concurrent_response_buffer_bytes: int = 33_554_432,
        telemetry: KestTelemetry | None = None,
    ) -> StatelessMcpVerifier:
        now_utc = (clock or (lambda: int(time.time())))()
        try:
            current = kest_kernel.CompiledBundle.from_bundles(
                trust_bundle_json, manifest_jws, policy_jws, now_utc
            )
            current.charter_effective_limits_json(agent_id)
        except ValueError as exc:
            code, msg = parse_kernel_value_error(exc)
            raise KestDeniedError(code, "", "0" * 32, msg) from exc
        cls._require_stateless_charter(current, agent_id)
        current_meta = parse_bundle_metadata(manifest_jws, current)

        previous: CompiledBundle | None = None
        previous_meta: BundleMetadata | None = None
        if (previous_manifest_jws is None) != (previous_policy_jws is None):
            raise KestDeniedError(
                DenialCode.BUNDLE_ROLLBACK_DETECTED,
                "",
                "0" * 32,
                "previous_manifest_jws and previous_policy_jws must both be provided",
            )
        if previous_manifest_jws is not None and previous_policy_jws is not None:
            try:
                previous = kest_kernel.CompiledBundle.from_bundles(
                    trust_bundle_json, previous_manifest_jws, previous_policy_jws, now_utc
                )
            except ValueError as exc:
                code, msg = parse_kernel_value_error(exc)
                raise KestDeniedError(code, "", "0" * 32, msg) from exc
            if previous.revocation_epoch < current.revocation_epoch:
                previous = None
            else:
                previous_meta = parse_bundle_metadata(previous_manifest_jws, previous)

        ring = BundleRing(trust_bundle_json, current, current_meta, previous, previous_meta)
        return cls(
            ring=ring,
            agent_id=agent_id,
            workload_signer=workload_signer,
            clock=clock,
            max_concurrent_response_buffer_bytes=max_concurrent_response_buffer_bytes,
            telemetry=telemetry,
        )

    def reload_bundle(self, manifest_jws: str, policy_jws: str) -> None:
        now_utc = self.clock()
        try:
            new_bundle = kest_kernel.CompiledBundle.from_bundles(
                self.ring.trust_bundle_json, manifest_jws, policy_jws, now_utc
            )
            new_bundle.charter_effective_limits_json(self.agent_id)
        except ValueError as exc:
            code, msg = parse_kernel_value_error(exc)
            raise KestDeniedError(code, "", "0" * 32, msg) from exc
        self._require_stateless_charter(new_bundle, self.agent_id)
        new_meta = parse_bundle_metadata(manifest_jws, new_bundle)
        self.ring.rotate(new_bundle, new_meta)

    def _sign_receipt(
        self,
        bundle: CompiledBundle,
        receipt_claims_json: str,
        *,
        coi_locks: dict[str, str],
        observed_zones_history: list[str],
        override_decision: str | None = None,
        override_denial_code: str | None = None,
        override_session_locked: bool | None = None,
        override_response_sha256: str | None = None,
        override_observed_zones: list[str] | None = None,
        override_added_taints: list[str] | None = None,
    ) -> str | None:
        claims = json.loads(receipt_claims_json)
        claims["kid"] = self.workload_signer.kid
        if override_observed_zones is not None:
            claims["observed_zones"] = sorted(set(override_observed_zones))
        if override_added_taints is not None:
            claims["added_taints"] = sorted(set(override_added_taints))
        finalized = bundle.finalize_mcp_receipt(
            json.dumps(claims),
            self.workload_signer.alg,
            None,
            coi_locks,
            observed_zones_history,
            override_decision=override_decision,
            override_denial_code=override_denial_code,
            override_session_locked=override_session_locked,
            override_response_sha256=override_response_sha256,
        )
        if finalized is None:
            return None
        return kest_kernel.sign_jws_jcs(
            "application/kest-receipt+jws",
            self.workload_signer.kid,
            self.workload_signer.alg,
            self.workload_signer.private_pkcs8_pem,
            finalized,
        )

    async def verify_and_execute_mcp_call(
        self,
        tool_id: str,
        clean_args: dict[str, Any],
        *,
        lineage_jws: str,
        pop_jws: str,
        approval_jws: str | None = None,
        req_sha: str,
        invoke: Callable[[], Awaitable[Any]],
    ) -> Any:
        now_utc = self.clock()
        entry_id = f"ent-{uuid.uuid4().hex}"
        with self.telemetry.start_eval_span() as (span, trace_id):
            if approval_jws is not None:
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=DenialCode.STATELESS_STORE_REQUIRED.value,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode="enforce",
                    manifest_id=self.ring.current.manifest_digest,
                    bundle_epoch=self.ring.current.bundle_epoch,
                    verifier_mode="stateless_verifier",
                )
                return build_denial_call_tool_result()

            unverified = _extract_unverified_jws_payload(lineage_jws)
            if not isinstance(unverified, dict):
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=DenialCode.MANIFEST_POP_FAILED.value,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode="enforce",
                    verifier_mode="stateless_verifier",
                )
                return build_denial_call_tool_result()

            issuer_id = unverified.get("issuer_agent_id")
            caller_sid = unverified.get("session_id")
            caller_scope_id = unverified.get("scope_id")
            eff_limits = unverified.get("effective_limits")
            if (
                not isinstance(issuer_id, str)
                or not isinstance(caller_sid, str)
                or not isinstance(caller_scope_id, str)
                or not isinstance(eff_limits, dict)
            ):
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=DenialCode.MANIFEST_POP_FAILED.value,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode="enforce",
                    verifier_mode="stateless_verifier",
                )
                return build_denial_call_tool_result()

            raw_digest = eff_limits.get("manifest_digest")
            matched = (
                self.ring.select_for_digest(raw_digest) if isinstance(raw_digest, str) else None
            )
            if matched is None:
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=DenialCode.BUNDLE_ROLLBACK_DETECTED.value,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode="enforce",
                    verifier_mode="stateless_verifier",
                )
                return build_denial_call_tool_result()
            bundle, _meta = matched

            server_session_id = f"mcp:{len(issuer_id.encode('utf-8'))}:{issuer_id}:{caller_sid}"
            local_limits = json.loads(bundle.charter_effective_limits_json(self.agent_id))
            caller_coi_raw = unverified.get("coi_locks")
            caller_coi = caller_coi_raw if isinstance(caller_coi_raw, dict) else {}
            snapshot_dict: dict[str, Any] = {
                "local_agent_id": self.agent_id,
                "session_id": server_session_id,
                "scope_id": caller_scope_id,
                "tip_hash": genesis_tip_hash(server_session_id),
                "state_version": 0,
                "pinned_manifest_digest": bundle.manifest_digest,
                "pinned_policy_digest": bundle.policy_digest,
                "pinned_bundle_epoch": bundle.bundle_epoch,
                "is_locked": False,
                "scope_taints": {},
                "scope_parents": {},
                "scope_limits": {},
                "coi_locks": {},
                "observed_zones": [],
                "quarantined_returns": 0,
                "quarantined_return_bytes": 0,
            }
            event_dict: dict[str, Any] = {
                "kind": "McpCall",
                "entry_id": entry_id,
                "scope_id": caller_scope_id,
                "server_session_id": server_session_id,
                "target_aud": self.agent_id,
                "expected_pop_sha256": req_sha,
                "lineage_jws": lineage_jws,
                "tool_id": tool_id,
                "args_json": clean_args,
                "normalized_request_sha256": req_sha,
                "local_charter_limits": local_limits,
                "verifier_mode": "stateless_verifier",
            }
            proofs_dict: dict[str, Any] = {
                "pop_jws": pop_jws,
                "approval_jws": None,
                "max_bundle_epoch": self.ring.current.bundle_epoch,
                "max_revocation_epoch": self.ring.current.revocation_epoch,
                "pop_jti_consumed": False,
                "approval_jti_consumed": False,
            }
            effect = bundle.evaluate(
                now_utc,
                json.dumps(snapshot_dict),
                json.dumps(event_dict),
                json.dumps(proofs_dict),
            )
            enf_mode = str(local_limits.get("enforcement_mode", "enforce"))

            if effect.decision == "Deny":
                denial_code = (
                    effect.denial_code.value
                    if effect.denial_code is not None
                    else DenialCode.CEDAR_DEFAULT_DENY.value
                )
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=denial_code,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    verifier_mode="stateless_verifier",
                )
                rcpt = None
                if effect.receipt_claims_out_json is not None:
                    rcpt = self._sign_receipt(
                        bundle,
                        effect.receipt_claims_out_json,
                        coi_locks=caller_coi,
                        observed_zones_history=[],
                        override_decision="Deny",
                        override_denial_code=denial_code,
                        override_response_sha256=_CANONICAL_DENIAL_SHA256,
                    )
                return build_denial_call_tool_result(receipt_jws=rcpt)

            if effect.receipt_claims_out_json is None:
                return build_denial_call_tool_result()

            intent_obj = json.loads(effect.intent_draft_json) if effect.intent_draft_json else {}
            pre_scoped_zone: str | None = intent_obj.get("zone_id")
            if pre_scoped_zone is None:
                pre_muts = json.loads(effect.state_mutations_json)
                obs_pre = pre_muts.get("added_observed_zones", [])
                if len(obs_pre) == 1:
                    pre_scoped_zone = str(obs_pre[0])

            raw_result = await invoke()
            normalized = normalize_mcp_result(raw_result)
            try:
                envelope_json, _ = serialize_mcp_result_envelope(normalized)
            except KestDeniedError as exc:
                rcpt = self._sign_receipt(
                    bundle,
                    effect.receipt_claims_out_json,
                    coi_locks=caller_coi,
                    observed_zones_history=[],
                    override_decision="Deny",
                    override_denial_code=exc.code.value,
                    override_session_locked=False,
                    override_response_sha256=_CANONICAL_DENIAL_SHA256,
                )
                return build_denial_call_tool_result(receipt_jws=rcpt)

            envelope_bytes = envelope_json.encode("utf-8")
            try:
                with self._buffer_budget.acquire(
                    len(envelope_bytes), entry_id=entry_id, trace_id=trace_id
                ):
                    resp_sha, _canonical_len = kest_kernel.compute_mcp_response_sha256(
                        envelope_json
                    )
                    resp_snap = dict(snapshot_dict)
                    resp_snap["scope_limits"] = {
                        caller_scope_id: {
                            "agent_id": self.agent_id,
                            "effective_limits": local_limits,
                            "remaining_depth": 0,
                        }
                    }
                    resp_snap["coi_locks"] = caller_coi
                    resp_effect = kest_kernel.evaluate_mcp_server_response(
                        bundle,
                        self.clock(),
                        json.dumps(resp_snap),
                        caller_scope_id,
                        tool_id,
                        pre_scoped_zone,
                        envelope_json,
                    )
            except KestDeniedError as exc:
                rcpt = self._sign_receipt(
                    bundle,
                    effect.receipt_claims_out_json,
                    coi_locks=caller_coi,
                    observed_zones_history=[],
                    override_decision="Deny",
                    override_denial_code=exc.code.value,
                    override_session_locked=False,
                    override_response_sha256=_CANONICAL_DENIAL_SHA256,
                )
                return build_denial_call_tool_result(receipt_jws=rcpt)
            except ValueError:
                rcpt = self._sign_receipt(
                    bundle,
                    effect.receipt_claims_out_json,
                    coi_locks=caller_coi,
                    observed_zones_history=[],
                    override_decision="Deny",
                    override_denial_code=DenialCode.NON_CANONICAL_PAYLOAD.value,
                    override_session_locked=False,
                    override_response_sha256=_CANONICAL_DENIAL_SHA256,
                )
                return build_denial_call_tool_result(receipt_jws=rcpt)

            resp_muts = json.loads(resp_effect.state_mutations_json)
            pre_claims_obj = json.loads(effect.receipt_claims_out_json)
            resp_obs = list(resp_muts.get("added_observed_zones", [])) or list(
                pre_claims_obj.get("observed_zones", [])
            )
            resp_taints = sorted(
                set(pre_claims_obj.get("added_taints", []))
                | set(resp_muts.get("added_scope_taints", {}).get(caller_scope_id, []))
            )
            resp_locked = bool(resp_muts.get("lock_session", False))
            if resp_effect.decision == "Deny":
                denial_val = (
                    resp_effect.denial_code.value
                    if resp_effect.denial_code is not None
                    else DenialCode.POST_RESPONSE_ZONE_VIOLATION.value
                )
                rcpt = self._sign_receipt(
                    bundle,
                    effect.receipt_claims_out_json,
                    coi_locks=caller_coi,
                    observed_zones_history=[],
                    override_decision="Deny",
                    override_denial_code=denial_val,
                    override_session_locked=resp_locked,
                    override_response_sha256=_CANONICAL_DENIAL_SHA256,
                    override_observed_zones=resp_obs,
                )
                self.telemetry.annotate_aborted_eval_span(
                    span,
                    entry_id=entry_id,
                    denial_code=denial_val,
                    event_kind="McpCall",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    verifier_mode="stateless_verifier",
                )
                return build_denial_call_tool_result(receipt_jws=rcpt)

            final_decision = (
                "ShadowAllow"
                if effect.decision == "ShadowAllow" or resp_effect.decision == "ShadowAllow"
                else "Allow"
            )
            final_denial = (
                resp_effect.denial_code.value
                if resp_effect.denial_code is not None
                else (effect.denial_code.value if effect.denial_code is not None else None)
            )
            rcpt = self._sign_receipt(
                bundle,
                effect.receipt_claims_out_json,
                coi_locks=caller_coi,
                observed_zones_history=[],
                override_decision=final_decision,
                override_denial_code=final_denial,
                override_session_locked=False,
                override_response_sha256=resp_sha,
                override_observed_zones=resp_obs,
                override_added_taints=resp_taints,
            )
            if rcpt is None:
                return build_denial_call_tool_result()

            self.telemetry.annotate_eval_span(
                span,
                entry_id=entry_id,
                root_hash="",
                tip_hash="",
                manifest_id=bundle.manifest_digest,
                bundle_epoch=bundle.bundle_epoch,
                session_seq=0,
                event_kind="McpCall",
                decision=final_decision,
                denial_code=final_denial,
                enforcement_mode=enf_mode,
                direction="inbound",
                verifier_mode="stateless_verifier",
            )
            return attach_mcp_receipt(normalized, rcpt)
