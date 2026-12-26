from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NoReturn, Protocol

import kest_kernel
from kest_kernel import CompiledBundle, DenialCode, KernelEffect

from kest_runtime._mcp_wire import CANONICAL_MCP_DENIAL_RESULT_JSON
from kest_runtime.errors import KestDeniedError, parse_kernel_value_error
from kest_runtime.otel import KestTelemetry
from kest_runtime.permit import ExecutionPermit, ResponseInspector
from kest_runtime.session import KestSession, SignerConfig
from kest_runtime.stores._engine import (
    NeedRetryEvalError,
    _extract_unverified_jws_payload,
    genesis_tip_hash,
)
from kest_runtime.stores._scrub import scrub_store_error
from kest_runtime.stores.base import (
    CommitResult,
    EntrySigner,
    LedgerSignInput,
    ResponseGateResult,
    SegmentSigner,
    SessionSnapshotData,
    SessionStateStore,
    ToolCallPermitContext,
)

if TYPE_CHECKING:
    from kest_runtime.runtime import BundleRing


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_entry_signer(ledger_signer: SignerConfig) -> EntrySigner:
    """Create a JWS-JCS ledger EntrySigner invoked inside BEGIN IMMEDIATE locks."""
    issuer_id = ledger_signer.issuer_id or "kest-svc"

    def _sign(inp: LedgerSignInput) -> str:
        payload = {
            "schema_version": "2.0",
            "kid": ledger_signer.kid,
            "issuer_id": issuer_id,
            "entry_id": inp.entry_id,
            "parent_hashes": inp.parent_hashes,
            "session_id": inp.session_id,
            "scope_id": inp.scope_id,
            "seq": inp.seq,
            "event_kind": inp.event_kind,
            "action_kind": inp.action_kind,
            "denial_code": inp.denial_code,
            "tool_id": inp.tool_id,
            "zone_id": inp.zone_id,
            "bundle_epoch": inp.bundle_epoch,
            "manifest_digest": inp.manifest_digest,
            "enforcement_mode": inp.enforcement_mode,
            "matched_cedar_rule_ids": inp.matched_cedar_rule_ids,
            "payload_sha256": inp.payload_sha256,
            "approval_jti": inp.approval_jti,
            "approver_kid": inp.approver_kid,
            "witnessed_peer": inp.witnessed_peer,
            "created_at_utc": inp.created_at_utc,
        }
        return kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws",
            ledger_signer.kid,
            ledger_signer.alg,
            ledger_signer.private_pkcs8_pem,
            json.dumps(payload),
        )

    return _sign


def make_segment_signer(ledger_signer: SignerConfig) -> SegmentSigner:
    """Create a JWS-JCS segment_meta SegmentSigner for rotated SQLite generations."""
    issuer_id = ledger_signer.issuer_id or "kest-svc"

    def _sign(claims: dict[str, Any]) -> str:
        payload = {
            **claims,
            "schema_version": "1.0",
            "kid": ledger_signer.kid,
            "issuer_id": issuer_id,
        }
        return kest_kernel.sign_jws_jcs(
            "application/kest-segment-meta+jws",
            ledger_signer.kid,
            ledger_signer.alg,
            ledger_signer.private_pkcs8_pem,
            json.dumps(payload),
        )

    return _sign


_CANONICAL_DENIAL_SHA256 = hashlib.sha256(
    CANONICAL_MCP_DENIAL_RESULT_JSON.encode("utf-8")
).hexdigest()


@dataclass(frozen=True)
class McpCallPermitContext:
    permit: ExecutionPermit | None
    commit: CommitResult
    pre_scoped_zone: str | None
    signed_receipt: str | None = None


@dataclass(frozen=True)
class BundleMetadata:
    zone_to_coi: dict[str, str]
    tool_specs: dict[str, dict[str, Any]]
    agent_enforcement: dict[str, str]
    agent_allowed_tools: dict[str, tuple[str, ...]]
    agent_max_quarantined_returns: dict[str, int] = field(default_factory=dict)
    agent_max_quarantined_bytes: dict[str, int] = field(default_factory=dict)
    agent_store_mode: dict[str, str] = field(default_factory=dict)
    tool_remote_aud: dict[str, str] = field(default_factory=dict)


def _extract_unverified_jws_header(jws: str) -> dict[str, Any] | None:
    import base64

    parts = jws.split(".")
    if len(parts) != 3:
        return None
    pad = "=" * ((4 - len(parts[0]) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((parts[0] + pad).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


def parse_bundle_metadata(
    manifest_jws: str,
    compiled_bundle: CompiledBundle | None = None,
) -> BundleMetadata:
    payload = _extract_unverified_jws_payload(manifest_jws) or {}
    zone_to_coi: dict[str, str] = {}
    for grp, zones in payload.get("coi_groups", {}).items():
        for z in zones:
            zone_to_coi[str(z)] = str(grp)
    tool_specs = {str(tid): dict(spec) for tid, spec in payload.get("tool_registry", {}).items()}
    tool_remote_aud: dict[str, str] = {}
    for tid, spec in tool_specs.items():
        if compiled_bundle is not None:
            ra = compiled_bundle.tool_remote_aud(tid)
            if ra is not None:
                tool_remote_aud[tid] = ra
        else:
            raw_ra = spec.get("remote_aud")
            if isinstance(raw_ra, str) and raw_ra:
                tool_remote_aud[tid] = raw_ra
    agent_enforcement: dict[str, str] = {}
    agent_allowed_tools: dict[str, tuple[str, ...]] = {}
    agent_max_quarantined_returns: dict[str, int] = {}
    agent_max_quarantined_bytes: dict[str, int] = {}
    agent_store_mode: dict[str, str] = {}
    for aid, charter in payload.get("agents", {}).items():
        aid_s = str(aid)
        agent_enforcement[aid_s] = str(charter.get("enforcement_mode", "enforce"))
        agent_allowed_tools[aid_s] = tuple(str(t) for t in charter.get("allowed_tools", []))
        agent_max_quarantined_returns[aid_s] = int(
            charter.get("max_quarantined_returns_per_session", 8)
        )
        agent_max_quarantined_bytes[aid_s] = int(charter.get("max_quarantined_return_bytes", 4096))
        if compiled_bundle is not None:
            agent_store_mode[aid_s] = compiled_bundle.agent_store_mode(aid_s)
        else:
            agent_store_mode[aid_s] = str(charter.get("store_mode") or "durable")
    return BundleMetadata(
        zone_to_coi=zone_to_coi,
        tool_specs=tool_specs,
        agent_enforcement=agent_enforcement,
        agent_allowed_tools=agent_allowed_tools,
        agent_max_quarantined_returns=agent_max_quarantined_returns,
        agent_max_quarantined_bytes=agent_max_quarantined_bytes,
        agent_store_mode=agent_store_mode,
        tool_remote_aud=tool_remote_aud,
    )


def _apply_inflight_to_virtual_snapshot(
    snap: SessionSnapshotData,
    local_agent_id: str,
    bundle: CompiledBundle,
    zone_to_coi: dict[str, str],
    *,
    exclude_entry_id: str | None = None,
    populate_root_tree: bool = True,
) -> dict[str, Any]:
    scope_taints = {k: dict(v) for k, v in snap.scope_taints.items()}
    scope_parents = dict(snap.scope_parents)
    scope_limits = {k: dict(v) for k, v in snap.scope_limits.items()}
    coi_locks = dict(snap.coi_locks)
    observed_zones = list(snap.observed_zones)
    is_locked = snap.is_locked

    if populate_root_tree and not scope_limits and snap.state_version == 0:
        limits_obj = json.loads(bundle.charter_effective_limits_json(local_agent_id))
        scope_limits["root"] = {
            "agent_id": local_agent_id,
            "effective_limits": limits_obj,
            "remaining_depth": limits_obj["remaining_depth"],
        }
        if not scope_parents:
            scope_parents["root"] = None

    next_v = snap.state_version + 1
    for rec in snap.active_inflight:
        if exclude_entry_id is not None and rec.entry_id == exclude_entry_id:
            continue
        bucket = scope_taints.setdefault(rec.scope_id, {})
        for t in rec.worst_taints:
            bucket.setdefault(t, next_v)
        by_grp: dict[str, set[str]] = {}
        for z in rec.worst_zones:
            grp = zone_to_coi.get(z)
            if grp is not None:
                by_grp.setdefault(grp, set()).add(z)
        for grp, zones in by_grp.items():
            if len(zones) == 1 and grp not in coi_locks:
                coi_locks[grp] = next(iter(zones))

    for rec in snap.expired_inflight:
        if exclude_entry_id is not None and rec.entry_id == exclude_entry_id:
            continue
        bucket = scope_taints.setdefault(rec.scope_id, {})
        for t in rec.worst_taints:
            bucket.setdefault(t, next_v)
        for z in rec.worst_zones:
            if z not in observed_zones:
                observed_zones.append(z)
        exp_by_grp: dict[str, set[str]] = {}
        for z in rec.worst_zones:
            grp = zone_to_coi.get(z)
            if grp is not None:
                exp_by_grp.setdefault(grp, set()).add(z)
        for grp, zones in exp_by_grp.items():
            if len(zones) == 1 and grp not in coi_locks:
                coi_locks[grp] = next(iter(zones))
        if any(len(zones) >= 2 for zones in exp_by_grp.values()):
            is_locked = True

    return {
        "local_agent_id": local_agent_id,
        "session_id": snap.session_id,
        "scope_id": snap.scope_id,
        "tip_hash": snap.tip_hash,
        "state_version": snap.state_version,
        "pinned_manifest_digest": snap.pinned_manifest_digest,
        "pinned_policy_digest": snap.pinned_policy_digest,
        "pinned_bundle_epoch": snap.pinned_bundle_epoch,
        "is_locked": is_locked,
        "scope_taints": scope_taints,
        "scope_parents": scope_parents,
        "scope_limits": scope_limits,
        "coi_locks": coi_locks,
        "observed_zones": observed_zones,
        "quarantined_returns": snap.quarantined_returns,
        "quarantined_return_bytes": snap.quarantined_return_bytes,
    }


def _genesis_snapshot(
    *,
    local_agent_id: str,
    session_id: str,
    scope_id: str,
    bundle: CompiledBundle,
    max_bundle_epoch: int,
    max_revocation_epoch: int,
    include_root_tree: bool = True,
) -> SessionSnapshotData:
    limits_obj = json.loads(bundle.charter_effective_limits_json(local_agent_id))
    scope_parents: dict[str, str | None] = {"root": None} if include_root_tree else {}
    scope_limits: dict[str, dict[str, Any]] = (
        {
            "root": {
                "agent_id": local_agent_id,
                "effective_limits": limits_obj,
                "remaining_depth": limits_obj["remaining_depth"],
            }
        }
        if include_root_tree
        else {}
    )
    return SessionSnapshotData(
        local_agent_id=local_agent_id,
        session_id=session_id,
        scope_id=scope_id,
        tip_hash=genesis_tip_hash(session_id),
        state_version=0,
        pinned_manifest_digest=bundle.manifest_digest,
        pinned_policy_digest=bundle.policy_digest,
        pinned_bundle_epoch=bundle.bundle_epoch,
        is_locked=False,
        scope_taints={},
        scope_parents=scope_parents,
        scope_limits=scope_limits,
        coi_locks={},
        observed_zones=[],
        quarantined_returns=0,
        quarantined_return_bytes=0,
        max_bundle_epoch=max_bundle_epoch,
        max_revocation_epoch=max_revocation_epoch,
    )


class CommitCoordinator(Protocol):
    async def execute_tool_call(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        tool_id: str,
        args: dict[str, Any],
        target_aud: str | None,
        entry_signer: EntrySigner,
        normalized_request_sha256: str | None = None,
        approval_jws: str | None = None,
        pop_jws: str | None = None,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        response_inspector_factory: Any = None,
        lineage_signer: SignerConfig | None = None,
    ) -> ToolCallPermitContext: ...

    async def execute_mcp_call(
        self,
        ring: BundleRing,
        local_agent_id: str,
        tool_id: str,
        clean_args: dict[str, Any],
        lineage_jws: str,
        pop_jws: str,
        approval_jws: str | None,
        req_sha: str,
        entry_signer: EntrySigner,
        workload_signer: SignerConfig,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        response_inspector_factory: Any = None,
    ) -> McpCallPermitContext: ...

    async def commit_tool_response(
        self,
        bundle: CompiledBundle,
        meta: BundleMetadata,
        session: KestSession,
        permit: ExecutionPermit,
        tool_id: str,
        entry_signer: EntrySigner,
        response_bytes: bytes,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        local_agent_id: str = "",
        pre_scoped_zone: str | None = None,
        action_kind: str | None = None,
        receipt_jws: str | None = None,
        receipt_claims_out_json: str | None = None,
        workload_signer: SignerConfig | None = None,
        receipt_out_box: list[str | None] | None = None,
        mcp_envelope: bool = False,
    ) -> ResponseGateResult: ...

    async def commit_handoff_out(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        child_scope_id: str,
        entry_signer: EntrySigner,
        lineage_signer: SignerConfig,
        subject_agent_id: str | None = None,
        ephemeral_bounds: dict[str, Any] | None = None,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> str: ...

    async def commit_handoff_in(
        self,
        ring: BundleRing,
        local_agent_id: str,
        target_aud: str,
        request_sha256: str,
        lineage_jws: str,
        pop_jws: str,
        entry_signer: EntrySigner,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> KestSession: ...

    async def commit_result_return(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        parent_scope_id: str,
        quarantine_schema_id: str | None,
        payload: dict[str, Any] | None,
        entry_signer: EntrySigner,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> CommitResult: ...


class CoalescedCommitCoordinator:
    """Executes single-transaction coalesced commits via SessionStateStore + LineageStore."""

    def __init__(self, store: SessionStateStore) -> None:
        self.store: SessionStateStore = store

    def _select_session_bundle(
        self,
        ring: BundleRing,
        existing: SessionSnapshotData | None,
        entry_id: str,
        trace_id: str,
    ) -> tuple[CompiledBundle, BundleMetadata]:
        if existing is None:
            return ring.current, ring.current_meta
        matched = ring.select_for_digest(existing.pinned_manifest_digest)
        if matched is None:
            raise KestDeniedError(
                DenialCode.BUNDLE_ROLLBACK_DETECTED,
                entry_id,
                trace_id,
                "session pinned manifest digest missing from BundleRing",
            )
        return matched

    @staticmethod
    def _finalize_commit(
        tel: KestTelemetry,
        span: Any,
        *,
        commit_res: CommitResult,
        trace_id: str,
        manifest_digest: str,
        event_kind: str,
        enforcement_mode: str,
        direction: str,
        kernel_eval_ms: float | None = None,
        store_commit_ms: float | None = None,
        quarantine_outcome: str | None = None,
        store_backend: str = "unknown",
        verifier_mode: str = "",
        remote_aud: str = "",
    ) -> None:
        tel.annotate_eval_span(
            span,
            entry_id=commit_res.entry_id,
            root_hash=commit_res.root_hash,
            tip_hash=commit_res.tip_hash,
            manifest_id=manifest_digest,
            bundle_epoch=commit_res.bundle_epoch,
            session_seq=commit_res.seq,
            event_kind=event_kind,
            decision=commit_res.decision,
            denial_code=commit_res.denial_code,
            enforcement_mode=enforcement_mode,
            direction=direction,
            kernel_eval_ms=kernel_eval_ms,
            store_commit_ms=store_commit_ms,
            quarantine_outcome=quarantine_outcome,
            store_backend=store_backend,
            verifier_mode=verifier_mode,
            remote_aud=remote_aud,
        )
        if commit_res.decision == "Deny":
            code = (
                DenialCode.from_str(commit_res.denial_code)
                if commit_res.denial_code is not None
                else DenialCode.CEDAR_DEFAULT_DENY
            )
            raise KestDeniedError(code, commit_res.entry_id, trace_id)

    @staticmethod
    def _handle_store_denied(
        tel: KestTelemetry,
        span: Any,
        denied: KestDeniedError,
        *,
        store_name: str,
        fallback_entry_id: str,
        fallback_trace_id: str,
        event_kind: str,
        direction: str,
        enforcement_mode: str,
        manifest_id: str,
        bundle_epoch: int,
        store_backend: str = "unknown",
    ) -> NoReturn:
        if denied.code in (
            DenialCode.LEDGER_WRITE_FAILED,
            DenialCode.SESSION_STORE_UNAVAILABLE,
        ):
            tel.record_store_error(store_name)
        resolved_entry_id = denied.entry_id or fallback_entry_id
        resolved_trace_id = denied.trace_id or fallback_trace_id
        tel.annotate_aborted_eval_span(
            span,
            entry_id=resolved_entry_id,
            denial_code=denied.code.value,
            event_kind=event_kind,
            direction=direction,
            enforcement_mode=enforcement_mode,
            manifest_id=manifest_id,
            bundle_epoch=bundle_epoch,
            store_backend=store_backend,
        )
        raise KestDeniedError(
            denied.code,
            resolved_entry_id,
            resolved_trace_id,
            denied.detail,
        ) from denied

    @staticmethod
    def _annotate_store_exception(
        tel: KestTelemetry,
        span: Any,
        exc: Exception,
        *,
        code: DenialCode,
        store_name: str,
        entry_id: str,
        trace_id: str,
        event_kind: str,
        direction: str,
        enforcement_mode: str,
        manifest_id: str,
        bundle_epoch: int,
        store_backend: str = "unknown",
    ) -> KestDeniedError:
        tel.record_store_error(store_name)
        tel.annotate_aborted_eval_span(
            span,
            entry_id=entry_id,
            denial_code=code.value,
            event_kind=event_kind,
            direction=direction,
            enforcement_mode=enforcement_mode,
            manifest_id=manifest_id,
            bundle_epoch=bundle_epoch,
            store_backend=store_backend,
        )
        return KestDeniedError(
            code,
            entry_id,
            trace_id,
            scrub_store_error(str(exc)),
        )

    async def execute_tool_call(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        tool_id: str,
        args: dict[str, Any],
        target_aud: str | None,
        entry_signer: EntrySigner,
        normalized_request_sha256: str | None = None,
        approval_jws: str | None = None,
        pop_jws: str | None = None,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        response_inspector_factory: Any = None,
        lineage_signer: SignerConfig | None = None,
    ) -> ToolCallPermitContext:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            args_canonical = kest_kernel.canonicalize_jcs(
                json.dumps({"tool_id": tool_id, "args": args})
            )
            payload_sha = _sha256_hex(args_canonical)

            appr_jti: str | None = None
            appr_kid: str | None = None
            if approval_jws is not None:
                appr_header = _extract_unverified_jws_header(approval_jws)
                if appr_header is not None and isinstance(appr_header.get("kid"), str):
                    appr_kid = appr_header["kid"]
                appr_claims = _extract_unverified_jws_payload(approval_jws)
                if appr_claims is not None:
                    raw_appr_jti = appr_claims.get("jti")
                    if isinstance(raw_appr_jti, str):
                        appr_jti = raw_appr_jti
                    if appr_kid is None and isinstance(appr_claims.get("kid"), str):
                        appr_kid = appr_claims["kid"]

            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            for _attempt in range(6):
                t_eval0 = time.perf_counter()
                try:
                    existing = await self.store.get_snapshot(
                        session.session_id, session.scope_id, now_utc
                    )
                    if existing is not None:
                        max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch
                    else:
                        max_be, max_re = await self.store.get_epoch_watermarks()
                except KestDeniedError as denied:
                    self._handle_store_denied(
                        tel,
                        span,
                        denied,
                        store_name="session_state",
                        fallback_entry_id=entry_id,
                        fallback_trace_id=trace_id,
                        event_kind="ToolCall",
                        direction="outbound",
                        enforcement_mode=ring.current_meta.agent_enforcement.get(
                            local_agent_id, "enforce"
                        ),
                        manifest_id=ring.current.manifest_digest,
                        bundle_epoch=ring.current.bundle_epoch,
                        store_backend=store_backend,
                    )
                except Exception as exc:
                    raise self._annotate_store_exception(
                        tel,
                        span,
                        exc,
                        code=DenialCode.SESSION_STORE_UNAVAILABLE,
                        store_name="session_state",
                        entry_id=entry_id,
                        trace_id=trace_id,
                        event_kind="ToolCall",
                        direction="outbound",
                        enforcement_mode=ring.current_meta.agent_enforcement.get(
                            local_agent_id, "enforce"
                        ),
                        manifest_id=ring.current.manifest_digest,
                        bundle_epoch=ring.current.bundle_epoch,
                        store_backend=store_backend,
                    ) from exc

                bundle, meta = self._select_session_bundle(ring, existing, entry_id, trace_id)
                spec_remote = meta.tool_remote_aud.get(tool_id)
                remote_aud = (
                    spec_remote
                    if spec_remote is not None and spec_remote != local_agent_id
                    else None
                )
                if remote_aud is not None:
                    if target_aud is not None and target_aud != remote_aud:
                        raise KestDeniedError(
                            DenialCode.APPROVAL_ARGS_MISMATCH,
                            entry_id,
                            trace_id,
                            "target_aud disagrees with ToolSpec.remote_aud",
                        )
                    effective_target_aud = remote_aud
                else:
                    if target_aud is not None and target_aud not in ("local", local_agent_id):
                        raise KestDeniedError(
                            DenialCode.APPROVAL_ARGS_MISMATCH,
                            entry_id,
                            trace_id,
                            "target_aud disagrees with local tool hosting",
                        )
                    effective_target_aud = target_aud or "local"

                snap = existing or _genesis_snapshot(
                    local_agent_id=local_agent_id,
                    session_id=session.session_id,
                    scope_id=session.scope_id,
                    bundle=bundle,
                    max_bundle_epoch=max_be,
                    max_revocation_epoch=max_re,
                )
                virtual_snap = _apply_inflight_to_virtual_snapshot(
                    snap, local_agent_id, bundle, meta.zone_to_coi
                )
                enf_mode = str(
                    virtual_snap["scope_limits"]
                    .get(session.scope_id, {})
                    .get("effective_limits", {})
                    .get(
                        "enforcement_mode",
                        meta.agent_enforcement.get(local_agent_id, "enforce"),
                    )
                )
                event_json = json.dumps(
                    {
                        "kind": "ToolCall",
                        "entry_id": entry_id,
                        "scope_id": session.scope_id,
                        "tool_id": tool_id,
                        "args_json": args,
                        "target_aud": effective_target_aud,
                        "normalized_request_sha256": normalized_request_sha256,
                    }
                )
                raw_proofs_json = json.dumps(
                    {
                        "pop_jws": pop_jws,
                        "approval_jws": approval_jws,
                        "max_bundle_epoch": max_be,
                        "max_revocation_epoch": max_re,
                        "pop_jti_consumed": False,
                        "approval_jti_consumed": (
                            appr_jti in snap.consumed_approval_jtis if appr_jti else False
                        ),
                    }
                )
                effect: KernelEffect = bundle.evaluate(
                    now_utc, json.dumps(virtual_snap), event_json, raw_proofs_json
                )
                eval_ms = (time.perf_counter() - t_eval0) * 1000.0
                tool_spec = meta.tool_specs.get(tool_id, {})
                egress_or_mutation = (
                    tool_spec.get("egress_class", "none") != "none"
                    or tool_spec.get("mutation_class", "none") != "none"
                )

                lineage_finalizer = None
                if (
                    remote_aud is not None
                    and lineage_signer is not None
                    and effect.decision != "Deny"
                ):
                    eff_limits_snapshot = virtual_snap["scope_limits"].get(
                        session.scope_id, {}
                    ).get("effective_limits") or json.loads(
                        bundle.charter_effective_limits_json(local_agent_id)
                    )
                    parent_scope_val = virtual_snap["scope_parents"].get(session.scope_id)
                    base_lineage_obj: dict[str, Any] = (
                        json.loads(effect.lineage_claims_out_json)
                        if effect.lineage_claims_out_json is not None
                        else {
                            "schema_version": "2.0",
                            "kid": lineage_signer.kid,
                            "issuer_agent_id": local_agent_id,
                            "subject_agent_id": remote_aud,
                            "scope_id": session.scope_id,
                            "parent_scope_id": parent_scope_val,
                            "session_id": session.session_id,
                            "parent_entry_id": entry_id,
                            "tip_hash": "0" * 64,
                            "state_version": snap.state_version + 1,
                            "bundle_epoch": bundle.bundle_epoch,
                            "revocation_epoch": bundle.revocation_epoch,
                            "effective_limits": eff_limits_snapshot,
                            "taints": [],
                            "coi_locks": {},
                            "depth": len(
                                eff_limits_snapshot.get("lineage_chain", [local_agent_id])
                            ),
                            "iat": now_utc,
                            "exp": now_utc + 300,
                        }
                    )

                    def _finalize_outbound_lineage(
                        outcome_tip_hash: str,
                        state_version: int,
                        live_taints: set[str],
                        live_coi_locks: dict[str, str],
                        _base_obj: dict[str, Any] = base_lineage_obj,
                        _signer: SignerConfig = lineage_signer,
                    ) -> str:
                        claims = dict(_base_obj)
                        claims["tip_hash"] = outcome_tip_hash
                        claims["state_version"] = state_version
                        claims["taints"] = sorted(live_taints)
                        claims["coi_locks"] = live_coi_locks
                        return kest_kernel.sign_jws_jcs(
                            "application/kest-lineage+jws",
                            _signer.kid,
                            _signer.alg,
                            _signer.private_pkcs8_pem,
                            json.dumps(claims),
                        )

                    lineage_finalizer = _finalize_outbound_lineage

                t_commit0 = time.perf_counter()
                try:
                    commit_res = await self.store.commit_precall_reservation(
                        snap,
                        effect,
                        entry_signer,
                        now_utc,
                        entry_id=entry_id,
                        scope_id=session.scope_id,
                        tool_id=tool_id,
                        payload_sha256=payload_sha,
                        bundle_epoch=bundle.bundle_epoch,
                        revocation_epoch=bundle.revocation_epoch,
                        manifest_digest=bundle.manifest_digest,
                        enforcement_mode=enf_mode,
                        egress_or_mutation=egress_or_mutation,
                        zone_to_coi=meta.zone_to_coi,
                        approval_jti=appr_jti if effect.consumed_approval_jti is not None else None,
                        approver_kid=appr_kid if effect.consumed_approval_jti is not None else None,
                        trace_id=trace_id,
                        lineage_finalizer=lineage_finalizer,
                    )
                except NeedRetryEvalError:
                    continue
                except KestDeniedError as denied:
                    self._handle_store_denied(
                        tel,
                        span,
                        denied,
                        store_name=store_backend,
                        fallback_entry_id=entry_id,
                        fallback_trace_id=trace_id,
                        event_kind="ToolCall",
                        direction="outbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    )
                except Exception as exc:
                    raise self._annotate_store_exception(
                        tel,
                        span,
                        exc,
                        code=DenialCode.LEDGER_WRITE_FAILED,
                        store_name=store_backend,
                        entry_id=entry_id,
                        trace_id=trace_id,
                        event_kind="ToolCall",
                        direction="outbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    ) from exc

                commit_ms = (time.perf_counter() - t_commit0) * 1000.0
                self._finalize_commit(
                    tel,
                    span,
                    commit_res=commit_res,
                    trace_id=trace_id,
                    manifest_digest=bundle.manifest_digest,
                    event_kind="ToolCall",
                    enforcement_mode=enf_mode,
                    direction="outbound",
                    kernel_eval_ms=eval_ms,
                    store_commit_ms=commit_ms,
                    store_backend=store_backend,
                    remote_aud=remote_aud or "",
                )
                if effect.permit_spec is None:
                    raise RuntimeError("Allow effect missing permit_spec")
                intent_obj = (
                    json.loads(effect.intent_draft_json) if effect.intent_draft_json else {}
                )
                pre_scoped_zone = intent_obj.get("zone_id")
                permit_box: list[ExecutionPermit] = []

                def _make_default_inspector(
                    _b: CompiledBundle,
                    _m: BundleMetadata,
                    _box: list[ExecutionPermit],
                ) -> ResponseInspector:
                    async def _inspector(
                        response_bytes: bytes,
                        *,
                        receipt_jws: str | None = None,
                    ) -> ResponseGateResult:
                        return await self.commit_tool_response(
                            _b,
                            _m,
                            session,
                            _box[0],
                            tool_id,
                            entry_signer,
                            response_bytes,
                            now_utc=now_utc,
                            telemetry=tel,
                            local_agent_id=local_agent_id,
                            receipt_jws=receipt_jws,
                        )

                    return _inspector

                inspector: ResponseInspector = (
                    response_inspector_factory(bundle, meta, pre_scoped_zone)
                    if response_inspector_factory is not None
                    else _make_default_inspector(bundle, meta, permit_box)
                )
                session.pinned_manifest_digest = bundle.manifest_digest
                permit = ExecutionPermit(
                    spec=effect.permit_spec,
                    entry_id=commit_res.entry_id,
                    trace_id=trace_id,
                    inspector=inspector,
                    is_two_phase=(tool_spec.get("zone_mode", {}).get("kind") == "two_phase"),
                    manifest_digest=bundle.manifest_digest,
                    remote_aud=effect.permit_spec.remote_aud,
                    outbound_lineage_jws=commit_res.signed_lineage,
                )
                permit_box.append(permit)
                permit.mark_intent_flushed(commit_res.entry_id)
                return ToolCallPermitContext(
                    permit=permit,
                    commit=commit_res,
                    pre_scoped_zone=pre_scoped_zone,
                )

            tel.record_store_error("session_state")
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                entry_id,
                trace_id,
                "parallel taint retry limit exhausted",
            )

    async def execute_mcp_call(
        self,
        ring: BundleRing,
        local_agent_id: str,
        tool_id: str,
        clean_args: dict[str, Any],
        lineage_jws: str,
        pop_jws: str,
        approval_jws: str | None,
        req_sha: str,
        entry_signer: EntrySigner,
        workload_signer: SignerConfig,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        response_inspector_factory: Any = None,
    ) -> McpCallPermitContext:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            unverified = _extract_unverified_jws_payload(lineage_jws)
            if not isinstance(unverified, dict):
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    entry_id,
                    trace_id,
                    "malformed Kest-Lineage payload",
                )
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
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    entry_id,
                    trace_id,
                    "malformed Kest-Lineage claim types",
                )
            raw_digest = eff_limits.get("manifest_digest")
            manifest_digest = raw_digest if isinstance(raw_digest, str) else ""
            matched = ring.select_for_digest(manifest_digest)
            if matched is None:
                raise KestDeniedError(
                    DenialCode.BUNDLE_ROLLBACK_DETECTED,
                    entry_id,
                    trace_id,
                    "incoming Kest-Lineage manifest_digest not present in BundleRing",
                )
            server_session_id = f"mcp:{len(issuer_id.encode('utf-8'))}:{issuer_id}:{caller_sid}"
            caller_coi_raw = unverified.get("coi_locks")
            caller_coi = (
                {str(k): str(v) for k, v in caller_coi_raw.items()}
                if isinstance(caller_coi_raw, dict)
                else {}
            )
            args_canonical = kest_kernel.canonicalize_jcs(
                json.dumps({"tool_id": tool_id, "args": clean_args})
            )
            payload_sha = _sha256_hex(args_canonical)

            pop_claims = _extract_unverified_jws_payload(pop_jws) or {}
            raw_pop_jti = pop_claims.get("jti")
            pop_jti = raw_pop_jti if isinstance(raw_pop_jti, str) else None

            appr_jti: str | None = None
            appr_kid: str | None = None
            if approval_jws is not None:
                appr_header = _extract_unverified_jws_header(approval_jws)
                if appr_header is not None and isinstance(appr_header.get("kid"), str):
                    appr_kid = appr_header["kid"]
                appr_claims = _extract_unverified_jws_payload(approval_jws)
                if appr_claims is not None:
                    raw_appr_jti = appr_claims.get("jti")
                    if isinstance(raw_appr_jti, str):
                        appr_jti = raw_appr_jti
                    if appr_kid is None and isinstance(appr_claims.get("kid"), str):
                        appr_kid = appr_claims["kid"]

            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            for _attempt in range(6):
                t_eval0 = time.perf_counter()
                try:
                    existing = await self.store.get_snapshot(
                        server_session_id, "root", now_utc, allow_unseen_handoff=True
                    )
                    if existing is not None:
                        max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch
                    else:
                        max_be, max_re = await self.store.get_epoch_watermarks()
                except KestDeniedError as denied:
                    self._handle_store_denied(
                        tel,
                        span,
                        denied,
                        store_name="session_state",
                        fallback_entry_id=entry_id,
                        fallback_trace_id=trace_id,
                        event_kind="McpCall",
                        direction="inbound",
                        enforcement_mode=matched[1].agent_enforcement.get(
                            local_agent_id, "enforce"
                        ),
                        manifest_id=matched[0].manifest_digest,
                        bundle_epoch=matched[0].bundle_epoch,
                        store_backend=store_backend,
                    )
                except Exception as exc:
                    raise self._annotate_store_exception(
                        tel,
                        span,
                        exc,
                        code=DenialCode.SESSION_STORE_UNAVAILABLE,
                        store_name="session_state",
                        entry_id=entry_id,
                        trace_id=trace_id,
                        event_kind="McpCall",
                        direction="inbound",
                        enforcement_mode=matched[1].agent_enforcement.get(
                            local_agent_id, "enforce"
                        ),
                        manifest_id=matched[0].manifest_digest,
                        bundle_epoch=matched[0].bundle_epoch,
                        store_backend=store_backend,
                    ) from exc

                bundle, meta = (
                    self._select_session_bundle(ring, existing, entry_id, trace_id)
                    if existing is not None
                    else matched
                )
                snap = existing or _genesis_snapshot(
                    local_agent_id=local_agent_id,
                    session_id=server_session_id,
                    scope_id="root",
                    bundle=bundle,
                    max_bundle_epoch=max_be,
                    max_revocation_epoch=max_re,
                    include_root_tree=False,
                )
                virtual_snap = _apply_inflight_to_virtual_snapshot(
                    snap,
                    local_agent_id,
                    bundle,
                    meta.zone_to_coi,
                    populate_root_tree=(existing is not None),
                )
                try:
                    local_charter_limits = json.loads(
                        bundle.charter_effective_limits_json(local_agent_id)
                    )
                except ValueError as exc:
                    code, msg = parse_kernel_value_error(exc)
                    raise KestDeniedError(code, entry_id, trace_id, msg) from exc

                event_json = json.dumps(
                    {
                        "kind": "McpCall",
                        "entry_id": entry_id,
                        "scope_id": caller_scope_id,
                        "server_session_id": server_session_id,
                        "target_aud": local_agent_id,
                        "expected_pop_sha256": req_sha,
                        "lineage_jws": lineage_jws,
                        "tool_id": tool_id,
                        "args_json": clean_args,
                        "normalized_request_sha256": req_sha,
                        "local_charter_limits": local_charter_limits,
                        "verifier_mode": "durable",
                    }
                )
                raw_proofs_json = json.dumps(
                    {
                        "pop_jws": pop_jws,
                        "approval_jws": approval_jws,
                        "max_bundle_epoch": max_be,
                        "max_revocation_epoch": max_re,
                        "pop_jti_consumed": (
                            pop_jti in snap.consumed_pop_jtis if pop_jti else False
                        ),
                        "approval_jti_consumed": (
                            appr_jti in snap.consumed_approval_jtis if appr_jti else False
                        ),
                    }
                )
                effect: KernelEffect = bundle.evaluate(
                    now_utc, json.dumps(virtual_snap), event_json, raw_proofs_json
                )
                eval_ms = (time.perf_counter() - t_eval0) * 1000.0
                mut_obj = json.loads(effect.state_mutations_json)
                enf_mode = str(
                    mut_obj.get("new_scope_limits", {})
                    .get("root", {})
                    .get("effective_limits", {})
                    .get(
                        "enforcement_mode",
                        virtual_snap["scope_limits"]
                        .get("root", {})
                        .get("effective_limits", {})
                        .get(
                            "enforcement_mode",
                            local_charter_limits.get(
                                "enforcement_mode",
                                meta.agent_enforcement.get(local_agent_id, "enforce"),
                            ),
                        ),
                    )
                )

                # Pre-auth failures never invoke Ed25519/ES256 receipt signing or DB writes.
                if effect.decision == "Deny" and effect.receipt_claims_out_json is None:
                    code = effect.denial_code or DenialCode.MANIFEST_POP_FAILED
                    tel.annotate_aborted_eval_span(
                        span,
                        entry_id=entry_id,
                        denial_code=code.value,
                        event_kind="McpCall",
                        direction="inbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                        verifier_mode="durable",
                    )
                    raise KestDeniedError(code, entry_id, trace_id)

                tool_spec = meta.tool_specs.get(tool_id, {})
                egress_or_mutation = (
                    tool_spec.get("egress_class", "none") != "none"
                    or tool_spec.get("mutation_class", "none") != "none"
                )
                base_claims_json = effect.receipt_claims_out_json
                receipt_finalizer = None
                if base_claims_json is not None:
                    merged_coi = dict(caller_coi)
                    merged_coi.update(snap.coi_locks)
                    obs_hist = list(snap.observed_zones)

                    def _finalize_tx1_receipt(
                        sid: str,
                        eid: str,
                        entry_sha: str,
                        final_decision: str,
                        final_denial_code: str | None,
                        final_session_locked: bool,
                        _base_json: str = base_claims_json,
                        _bundle: CompiledBundle = bundle,
                        _signer: SignerConfig = workload_signer,
                        _coi: dict[str, str] = merged_coi,
                        _obs_hist: list[str] = obs_hist,
                    ) -> str | None:
                        claims = json.loads(_base_json)
                        claims["kid"] = _signer.kid
                        wp_json = json.dumps(
                            {"session_id": sid, "entry_id": eid, "tip_hash": entry_sha}
                        )
                        finalized = _bundle.finalize_mcp_receipt(
                            json.dumps(claims),
                            _signer.alg,
                            wp_json,
                            _coi,
                            _obs_hist,
                            override_decision=final_decision,
                            override_denial_code=final_denial_code,
                            override_session_locked=final_session_locked,
                            override_response_sha256=(
                                _CANONICAL_DENIAL_SHA256 if final_decision == "Deny" else None
                            ),
                        )
                        if finalized is None:
                            return None
                        return kest_kernel.sign_jws_jcs(
                            "application/kest-receipt+jws",
                            _signer.kid,
                            _signer.alg,
                            _signer.private_pkcs8_pem,
                            finalized,
                        )

                    receipt_finalizer = _finalize_tx1_receipt

                t_commit0 = time.perf_counter()
                try:
                    commit_res = await self.store.commit_precall_reservation(
                        snap,
                        effect,
                        entry_signer,
                        now_utc,
                        entry_id=entry_id,
                        scope_id=caller_scope_id,
                        tool_id=tool_id,
                        payload_sha256=payload_sha,
                        bundle_epoch=bundle.bundle_epoch,
                        revocation_epoch=bundle.revocation_epoch,
                        manifest_digest=bundle.manifest_digest,
                        enforcement_mode=enf_mode,
                        egress_or_mutation=egress_or_mutation,
                        zone_to_coi=meta.zone_to_coi,
                        approval_jti=appr_jti if effect.consumed_approval_jti is not None else None,
                        approver_kid=appr_kid if effect.consumed_approval_jti is not None else None,
                        trace_id=trace_id,
                        action_kind="McpCall",
                        pop_jti=(
                            effect.consumed_pop_jti[0]
                            if effect.consumed_pop_jti is not None
                            else None
                        ),
                        pop_exp=(
                            effect.consumed_pop_jti[1]
                            if effect.consumed_pop_jti is not None
                            else None
                        ),
                        allow_unseen_handoff=True,
                        state_scope_id="root",
                        receipt_finalizer=receipt_finalizer,
                    )
                except NeedRetryEvalError:
                    continue
                except KestDeniedError as denied:
                    self._handle_store_denied(
                        tel,
                        span,
                        denied,
                        store_name=store_backend,
                        fallback_entry_id=entry_id,
                        fallback_trace_id=trace_id,
                        event_kind="McpCall",
                        direction="inbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    )
                except Exception as exc:
                    raise self._annotate_store_exception(
                        tel,
                        span,
                        exc,
                        code=DenialCode.LEDGER_WRITE_FAILED,
                        store_name=store_backend,
                        entry_id=entry_id,
                        trace_id=trace_id,
                        event_kind="McpCall",
                        direction="inbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    ) from exc

                commit_ms = (time.perf_counter() - t_commit0) * 1000.0
                if commit_res.decision == "Deny":
                    tel.annotate_eval_span(
                        span,
                        entry_id=commit_res.entry_id,
                        root_hash=commit_res.root_hash,
                        tip_hash=commit_res.tip_hash,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=commit_res.bundle_epoch,
                        session_seq=commit_res.seq,
                        event_kind="McpCall",
                        decision=commit_res.decision,
                        denial_code=commit_res.denial_code,
                        enforcement_mode=enf_mode,
                        direction="inbound",
                        kernel_eval_ms=eval_ms,
                        store_commit_ms=commit_ms,
                        store_backend=store_backend,
                        verifier_mode="durable",
                    )
                    return McpCallPermitContext(
                        permit=None,
                        commit=commit_res,
                        pre_scoped_zone=None,
                        signed_receipt=commit_res.signed_receipt,
                    )

                self._finalize_commit(
                    tel,
                    span,
                    commit_res=commit_res,
                    trace_id=trace_id,
                    manifest_digest=bundle.manifest_digest,
                    event_kind="McpCall",
                    enforcement_mode=enf_mode,
                    direction="inbound",
                    kernel_eval_ms=eval_ms,
                    store_commit_ms=commit_ms,
                    store_backend=store_backend,
                    verifier_mode="durable",
                )
                if effect.permit_spec is None or base_claims_json is None:
                    raise RuntimeError("Allow McpCall effect missing permit_spec or receipt claims")
                intent_obj = (
                    json.loads(effect.intent_draft_json) if effect.intent_draft_json else {}
                )
                pre_scoped_zone = intent_obj.get("zone_id")
                server_session = KestSession(
                    session_id=server_session_id,
                    scope_id="root",
                    trace_id=trace_id,
                    pinned_manifest_digest=bundle.manifest_digest,
                )
                permit_box: list[ExecutionPermit] = []

                def _make_default_mcp_inspector(
                    _b: CompiledBundle,
                    _m: BundleMetadata,
                    _ss: KestSession,
                    _psz: str | None,
                    _bcj: str,
                    _box: list[ExecutionPermit],
                ) -> ResponseInspector:
                    async def _mcp_inspector(
                        response_bytes: bytes,
                        *,
                        receipt_jws: str | None = None,
                    ) -> ResponseGateResult:
                        return await self.commit_tool_response(
                            _b,
                            _m,
                            _ss,
                            _box[0],
                            tool_id,
                            entry_signer,
                            response_bytes,
                            now_utc=now_utc,
                            telemetry=tel,
                            local_agent_id=local_agent_id,
                            pre_scoped_zone=_psz,
                            action_kind="McpCall",
                            receipt_jws=receipt_jws,
                            receipt_claims_out_json=_bcj,
                            workload_signer=workload_signer,
                        )

                    return _mcp_inspector

                inspector: ResponseInspector = (
                    response_inspector_factory(
                        bundle, meta, pre_scoped_zone, base_claims_json, server_session
                    )
                    if response_inspector_factory is not None
                    else _make_default_mcp_inspector(
                        bundle, meta, server_session, pre_scoped_zone, base_claims_json, permit_box
                    )
                )
                permit = ExecutionPermit(
                    spec=effect.permit_spec,
                    entry_id=commit_res.entry_id,
                    trace_id=trace_id,
                    inspector=inspector,
                    is_two_phase=(tool_spec.get("zone_mode", {}).get("kind") == "two_phase"),
                    manifest_digest=bundle.manifest_digest,
                )
                permit_box.append(permit)
                permit.mark_intent_flushed(commit_res.entry_id)
                return McpCallPermitContext(
                    permit=permit,
                    commit=commit_res,
                    pre_scoped_zone=pre_scoped_zone,
                    signed_receipt=commit_res.signed_receipt,
                )

            tel.record_store_error("session_state")
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                entry_id,
                trace_id,
                "parallel taint retry limit exhausted",
            )

    async def commit_tool_response(
        self,
        bundle: CompiledBundle,
        meta: BundleMetadata,
        session: KestSession,
        permit: ExecutionPermit,
        tool_id: str,
        entry_signer: EntrySigner,
        response_bytes: bytes,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
        local_agent_id: str = "",
        pre_scoped_zone: str | None = None,
        action_kind: str | None = None,
        receipt_jws: str | None = None,
        receipt_claims_out_json: str | None = None,
        workload_signer: SignerConfig | None = None,
        receipt_out_box: list[str | None] | None = None,
        mcp_envelope: bool = False,
    ) -> ResponseGateResult:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            outcome_entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            payload_sha = _sha256_hex(response_bytes)
            tool_spec = meta.tool_specs.get(tool_id, {})
            is_two_phase = tool_spec.get("zone_mode", {}).get("kind") == "two_phase"
            eff_action_kind = (
                action_kind
                if action_kind is not None
                else ("ToolResponseInspect" if is_two_phase else "ToolCall")
            )
            is_mcp_server_tx2 = eff_action_kind == "McpCall"
            is_remote_caller = (not is_mcp_server_tx2) and (permit.remote_aud is not None)
            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            t_eval0 = time.perf_counter()
            try:
                existing = await self.store.get_snapshot(
                    session.session_id, session.scope_id, now_utc
                )
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name="session_state",
                    fallback_entry_id=outcome_entry_id,
                    fallback_trace_id=trace_id,
                    event_kind=eff_action_kind,
                    direction="inbound",
                    enforcement_mode=meta.agent_enforcement.get(local_agent_id, "enforce"),
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.SESSION_STORE_UNAVAILABLE,
                    store_name="session_state",
                    entry_id=outcome_entry_id,
                    trace_id=trace_id,
                    event_kind=eff_action_kind,
                    direction="inbound",
                    enforcement_mode=meta.agent_enforcement.get(local_agent_id, "enforce"),
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            if existing is None:
                tel.record_reclaimed_late_arrival(store_backend)
                reclaimed = KestDeniedError(
                    DenialCode.EXECUTION_PERMIT_MISSING,
                    outcome_entry_id,
                    trace_id,
                    "inflight intent lease expired and reclaimed as INDETERMINATE",
                )
                self._handle_store_denied(
                    tel,
                    span,
                    reclaimed,
                    store_name=store_backend,
                    fallback_entry_id=outcome_entry_id,
                    fallback_trace_id=trace_id,
                    event_kind=eff_action_kind,
                    direction="inbound",
                    enforcement_mode="enforce",
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            agent = local_agent_id or existing.local_agent_id or ""
            if not agent and session.scope_id in existing.scope_limits:
                agent = str(existing.scope_limits[session.scope_id].get("agent_id", ""))
            virtual_snap = _apply_inflight_to_virtual_snapshot(
                existing,
                agent,
                bundle,
                meta.zone_to_coi,
                exclude_entry_id=permit.entry_id,
            )
            enf_mode = str(
                virtual_snap["scope_limits"]
                .get(session.scope_id, {})
                .get("effective_limits", {})
                .get("enforcement_mode", "enforce")
            )

            witnessed_peer: dict[str, str] | None = None
            extra_parents: list[str] | None = None
            receipt_finalizer = None

            if is_mcp_server_tx2 or (mcp_envelope and not is_remote_caller):
                try:
                    envelope_json = response_bytes.decode("utf-8")
                    resp_sha, _canonical_len = kest_kernel.compute_mcp_response_sha256(
                        envelope_json
                    )
                    effect = kest_kernel.evaluate_mcp_server_response(
                        bundle,
                        now_utc,
                        json.dumps(virtual_snap),
                        session.scope_id,
                        tool_id,
                        pre_scoped_zone,
                        envelope_json,
                    )
                except (UnicodeDecodeError, ValueError):
                    resp_sha = _CANONICAL_DENIAL_SHA256
                    effect = kest_kernel.evaluate_mcp_server_response(
                        bundle,
                        now_utc,
                        json.dumps(virtual_snap),
                        session.scope_id,
                        tool_id,
                        pre_scoped_zone,
                        "",
                    )
                if (
                    is_mcp_server_tx2
                    and receipt_claims_out_json is not None
                    and workload_signer is not None
                ):
                    resp_muts = json.loads(effect.state_mutations_json)
                    pre_claims_obj = json.loads(receipt_claims_out_json)
                    resp_obs = list(resp_muts.get("added_observed_zones", [])) or list(
                        pre_claims_obj.get("observed_zones", [])
                    )
                    resp_taints = sorted(
                        set(pre_claims_obj.get("added_taints", []))
                        | set(resp_muts.get("added_scope_taints", {}).get(session.scope_id, []))
                    )

                    coi_snapshot = dict(existing.coi_locks)
                    obs_hist_snapshot = list(existing.observed_zones)

                    def _finalize_tx2_receipt(
                        sid: str,
                        eid: str,
                        entry_sha: str,
                        final_decision: str,
                        final_denial_code: str | None,
                        final_session_locked: bool,
                        _base_obj: dict[str, Any] = pre_claims_obj,
                        _bundle: CompiledBundle = bundle,
                        _signer: SignerConfig = workload_signer,
                        _coi: dict[str, str] = coi_snapshot,
                        _obs_hist: list[str] = obs_hist_snapshot,
                        _resp_obs: list[str] = resp_obs,
                        _resp_taints: list[str] = resp_taints,
                        _resp_sha: str = resp_sha,
                    ) -> str | None:
                        claims = dict(_base_obj)
                        claims["kid"] = _signer.kid
                        claims["observed_zones"] = sorted(set(_resp_obs))
                        claims["added_taints"] = _resp_taints
                        wp_json = json.dumps(
                            {"session_id": sid, "entry_id": eid, "tip_hash": entry_sha}
                        )
                        finalized = _bundle.finalize_mcp_receipt(
                            json.dumps(claims),
                            _signer.alg,
                            wp_json,
                            _coi,
                            _obs_hist,
                            override_decision=final_decision,
                            override_denial_code=final_denial_code,
                            override_session_locked=final_session_locked,
                            override_response_sha256=(
                                _CANONICAL_DENIAL_SHA256 if final_decision == "Deny" else _resp_sha
                            ),
                        )
                        if finalized is None:
                            return None
                        return kest_kernel.sign_jws_jcs(
                            "application/kest-receipt+jws",
                            _signer.kid,
                            _signer.alg,
                            _signer.private_pkcs8_pem,
                            finalized,
                        )

                    receipt_finalizer = _finalize_tx2_receipt
            elif is_remote_caller:
                effect = bundle.inspect_mcp_response_bytes(
                    json.dumps(virtual_snap),
                    session.scope_id,
                    tool_id,
                    pre_scoped_zone,
                    receipt_jws,
                    permit.remote_aud,
                    permit.bound_pop_jti,
                    permit.bound_request_sha256,
                    response_bytes,
                    now_utc,
                )
                if effect.witnessed_peer_json is not None:
                    raw_wp = json.loads(effect.witnessed_peer_json)
                    if isinstance(raw_wp, dict):
                        witnessed_peer = {str(k): str(v) for k, v in raw_wp.items()}
                        if witnessed_peer.get("tip_hash"):
                            extra_parents = [witnessed_peer["tip_hash"]]
            else:
                if len(response_bytes) > permit.spec.max_response_bytes:
                    # Avoid shipping oversized buffer into PyO3; kernel still enforces size too
                    truncated_for_eval = response_bytes[: permit.spec.max_response_bytes + 1]
                else:
                    truncated_for_eval = response_bytes

                event_json = json.dumps(
                    {
                        "kind": "ToolResponseInspect",
                        "entry_id": outcome_entry_id,
                        "scope_id": session.scope_id,
                        "tool_id": tool_id,
                        "pre_scoped_zone": pre_scoped_zone,
                        "response_bytes": list(truncated_for_eval),
                    }
                )
                effect = bundle.evaluate(now_utc, json.dumps(virtual_snap), event_json, "{}")
            eval_ms = (time.perf_counter() - t_eval0) * 1000.0

            t_commit0 = time.perf_counter()
            try:
                commit_res = await self.store.commit_post_response(
                    session.session_id,
                    session.scope_id,
                    permit.entry_id,
                    outcome_entry_id,
                    tool_id,
                    eff_action_kind,
                    effect,
                    entry_signer,
                    now_utc,
                    payload_sha256=payload_sha,
                    bundle_epoch=bundle.bundle_epoch,
                    manifest_digest=bundle.manifest_digest,
                    enforcement_mode=enf_mode,
                    zone_to_coi=meta.zone_to_coi,
                    extra_parent_hashes=extra_parents,
                    witnessed_peer=witnessed_peer,
                    receipt_finalizer=receipt_finalizer,
                    trace_id=trace_id,
                )
            except KestDeniedError as denied:
                if denied.code == DenialCode.EXECUTION_PERMIT_MISSING:
                    tel.record_reclaimed_late_arrival(store_backend)
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name=store_backend,
                    fallback_entry_id=outcome_entry_id,
                    fallback_trace_id=trace_id,
                    event_kind=eff_action_kind,
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.LEDGER_WRITE_FAILED,
                    store_name=store_backend,
                    entry_id=outcome_entry_id,
                    trace_id=trace_id,
                    event_kind=eff_action_kind,
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            commit_ms = (time.perf_counter() - t_commit0) * 1000.0
            if receipt_out_box is not None:
                receipt_out_box.append(commit_res.signed_receipt)
            if is_remote_caller:
                rcpt_size = len(receipt_jws.encode("utf-8")) if receipt_jws is not None else None
                if commit_res.denial_code == DenialCode.RECEIPT_MISSING.value:
                    rcpt_outcome = "missing"
                elif commit_res.denial_code == DenialCode.RECEIPT_VERIFICATION_FAILED.value:
                    rcpt_outcome = "invalid_sig"
                elif commit_res.decision == "Deny" and witnessed_peer is not None:
                    rcpt_outcome = "verified_deny"
                elif commit_res.decision == "Deny":
                    rcpt_outcome = "overflow_lock"
                else:
                    rcpt_outcome = "ok"
                tel.record_receipt_verification(rcpt_outcome, permit.remote_aud or "", rcpt_size)
            self._finalize_commit(
                tel,
                span,
                commit_res=commit_res,
                trace_id=trace_id,
                manifest_digest=bundle.manifest_digest,
                event_kind=eff_action_kind,
                enforcement_mode=enf_mode,
                direction="inbound",
                kernel_eval_ms=eval_ms,
                store_commit_ms=commit_ms,
                store_backend=store_backend,
                verifier_mode="durable" if is_mcp_server_tx2 else "",
                remote_aud=permit.remote_aud or "",
            )
            return ResponseGateResult(
                decision=commit_res.decision,
                commit=commit_res,
                denial_code=commit_res.denial_code,
            )

    async def commit_handoff_out(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        child_scope_id: str,
        entry_signer: EntrySigner,
        lineage_signer: SignerConfig,
        subject_agent_id: str | None = None,
        ephemeral_bounds: dict[str, Any] | None = None,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> str:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            subject_str = subject_agent_id or f"ephemeral:{local_agent_id}:{child_scope_id}"
            payload_sha = _sha256_hex(
                kest_kernel.canonicalize_jcs(
                    json.dumps(
                        {
                            "issuer_agent_id": local_agent_id,
                            "subject_agent_id": subject_str,
                            "child_scope_id": child_scope_id,
                        }
                    )
                )
            )
            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            try:
                existing = await self.store.get_snapshot(
                    session.session_id, session.scope_id, now_utc
                )
                if existing is not None:
                    max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch
                else:
                    max_be, max_re = await self.store.get_epoch_watermarks()
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name="session_state",
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="HandoffOut",
                    direction="outbound",
                    enforcement_mode=ring.current_meta.agent_enforcement.get(
                        local_agent_id, "enforce"
                    ),
                    manifest_id=ring.current.manifest_digest,
                    bundle_epoch=ring.current.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.SESSION_STORE_UNAVAILABLE,
                    store_name="session_state",
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="HandoffOut",
                    direction="outbound",
                    enforcement_mode=ring.current_meta.agent_enforcement.get(
                        local_agent_id, "enforce"
                    ),
                    manifest_id=ring.current.manifest_digest,
                    bundle_epoch=ring.current.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            bundle, meta = self._select_session_bundle(ring, existing, entry_id, trace_id)
            session.pinned_manifest_digest = bundle.manifest_digest
            snap = existing or _genesis_snapshot(
                local_agent_id=local_agent_id,
                session_id=session.session_id,
                scope_id=session.scope_id,
                bundle=bundle,
                max_bundle_epoch=max_be,
                max_revocation_epoch=max_re,
            )
            virtual_snap = _apply_inflight_to_virtual_snapshot(
                snap,
                local_agent_id,
                bundle,
                meta.zone_to_coi,
                populate_root_tree=(existing is not None),
            )
            enf_mode = str(
                virtual_snap["scope_limits"]
                .get(session.scope_id, {})
                .get("effective_limits", {})
                .get("enforcement_mode", "enforce")
            )
            event_json = json.dumps(
                {
                    "kind": "HandoffOut",
                    "entry_id": entry_id,
                    "issuer_agent_id": local_agent_id,
                    "signer_kid": lineage_signer.kid,
                    "signer_alg": lineage_signer.alg,
                    "parent_scope_id": session.scope_id,
                    "child_scope_id": child_scope_id,
                    "subject_agent_id": subject_agent_id,
                    "ephemeral_bounds": ephemeral_bounds,
                    "ttl_seconds": 300,
                }
            )
            raw_proofs_json = json.dumps(
                {"max_bundle_epoch": max_be, "max_revocation_epoch": max_re}
            )
            effect = bundle.evaluate(now_utc, json.dumps(virtual_snap), event_json, raw_proofs_json)

            def _finalize_lineage(
                outcome_tip_hash: str,
                state_version: int,
                live_taints: set[str],
                live_coi_locks: dict[str, str],
            ) -> str:
                if effect.lineage_claims_out_json is None:
                    raise RuntimeError("HandoffOut effect missing lineage_claims_out_json")
                claims = json.loads(effect.lineage_claims_out_json)
                claims["tip_hash"] = outcome_tip_hash
                claims["state_version"] = state_version
                claims["taints"] = sorted(live_taints)
                claims["coi_locks"] = live_coi_locks
                return kest_kernel.sign_jws_jcs(
                    "application/kest-lineage+jws",
                    lineage_signer.kid,
                    lineage_signer.alg,
                    lineage_signer.private_pkcs8_pem,
                    json.dumps(claims),
                )

            try:
                commit_res, _, signed_lineage = await self.store.commit_handoff_or_return(
                    snap,
                    effect,
                    entry_signer,
                    now_utc,
                    entry_id=entry_id,
                    scope_id=session.scope_id,
                    action_kind="HandoffOut",
                    payload_sha256=payload_sha,
                    bundle_epoch=bundle.bundle_epoch,
                    revocation_epoch=bundle.revocation_epoch,
                    manifest_digest=bundle.manifest_digest,
                    enforcement_mode=enf_mode,
                    zone_to_coi=meta.zone_to_coi,
                    trace_id=trace_id,
                    lineage_finalizer=(
                        _finalize_lineage
                        if effect.decision != "Deny" and effect.lineage_claims_out_json is not None
                        else None
                    ),
                )
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name=store_backend,
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="HandoffOut",
                    direction="outbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.LEDGER_WRITE_FAILED,
                    store_name=store_backend,
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="HandoffOut",
                    direction="outbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            self._finalize_commit(
                tel,
                span,
                commit_res=commit_res,
                trace_id=trace_id,
                manifest_digest=bundle.manifest_digest,
                event_kind="HandoffOut",
                enforcement_mode=enf_mode,
                direction="outbound",
                store_backend=store_backend,
            )
            if signed_lineage is None:
                raise RuntimeError("HandoffOut commit returned no signed lineage")
            return signed_lineage

    async def commit_handoff_in(
        self,
        ring: BundleRing,
        local_agent_id: str,
        target_aud: str,
        request_sha256: str,
        lineage_jws: str,
        pop_jws: str,
        entry_signer: EntrySigner,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> KestSession:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            claims = _extract_unverified_jws_payload(lineage_jws)
            if claims is None:
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    entry_id,
                    trace_id,
                    "malformed Kest-Lineage payload",
                )
            raw_session_id = claims.get("session_id")
            raw_scope_id = claims.get("scope_id")
            eff_limits = claims.get("effective_limits")
            if (
                not isinstance(raw_session_id, str)
                or not isinstance(raw_scope_id, str)
                or not isinstance(eff_limits, dict)
            ):
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    entry_id,
                    trace_id,
                    "malformed Kest-Lineage claim types",
                )
            session_id = raw_session_id
            scope_id = raw_scope_id
            raw_digest = eff_limits.get("manifest_digest")
            manifest_digest = raw_digest if isinstance(raw_digest, str) else ""

            matched = ring.select_for_digest(manifest_digest)
            if matched is None:
                raise KestDeniedError(
                    DenialCode.BUNDLE_ROLLBACK_DETECTED,
                    entry_id,
                    trace_id,
                    "incoming Kest-Lineage manifest_digest not present in BundleRing",
                )
            bundle, meta = matched
            payload_sha = _sha256_hex(lineage_jws.encode("utf-8"))
            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            try:
                existing = await self.store.get_snapshot(
                    session_id, scope_id, now_utc, allow_unseen_handoff=True
                )
                if existing is not None:
                    max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch
                else:
                    max_be, max_re = await self.store.get_epoch_watermarks()
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name="session_state",
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="HandoffIn",
                    direction="inbound",
                    enforcement_mode=meta.agent_enforcement.get(local_agent_id, "enforce"),
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.SESSION_STORE_UNAVAILABLE,
                    store_name="session_state",
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="HandoffIn",
                    direction="inbound",
                    enforcement_mode=meta.agent_enforcement.get(local_agent_id, "enforce"),
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            snap = existing or _genesis_snapshot(
                local_agent_id=local_agent_id,
                session_id=session_id,
                scope_id=scope_id,
                bundle=bundle,
                max_bundle_epoch=max_be,
                max_revocation_epoch=max_re,
                include_root_tree=False,
            )
            virtual_snap = _apply_inflight_to_virtual_snapshot(
                snap,
                local_agent_id,
                bundle,
                meta.zone_to_coi,
                populate_root_tree=(existing is not None),
            )
            try:
                local_charter_limits = json.loads(
                    bundle.charter_effective_limits_json(local_agent_id)
                )
            except ValueError as exc:
                code, msg = parse_kernel_value_error(exc)
                raise KestDeniedError(code, entry_id, trace_id, msg) from exc

            pop_claims = _extract_unverified_jws_payload(pop_jws) or {}
            raw_pop_jti = pop_claims.get("jti")
            pop_jti = raw_pop_jti if isinstance(raw_pop_jti, str) else None
            event_json = json.dumps(
                {
                    "kind": "HandoffIn",
                    "entry_id": entry_id,
                    "target_aud": target_aud,
                    "expected_pop_sha256": request_sha256,
                    "lineage_jws": lineage_jws,
                    "local_charter_limits": local_charter_limits,
                }
            )
            raw_proofs_json = json.dumps(
                {
                    "pop_jws": pop_jws,
                    "max_bundle_epoch": max_be,
                    "max_revocation_epoch": max_re,
                    "pop_jti_consumed": (pop_jti in snap.consumed_pop_jtis if pop_jti else False),
                }
            )
            effect = bundle.evaluate(now_utc, json.dumps(virtual_snap), event_json, raw_proofs_json)
            mut_obj = json.loads(effect.state_mutations_json)
            narrowed_enf = (
                mut_obj.get("new_scope_limits", {})
                .get(scope_id, {})
                .get("effective_limits", {})
                .get("enforcement_mode")
            )
            enf_mode = str(
                narrowed_enf
                or local_charter_limits.get(
                    "enforcement_mode",
                    meta.agent_enforcement.get(local_agent_id, "enforce"),
                )
            )
            incoming_entry_id = str(claims.get("parent_entry_id", ""))
            incoming_tip_hash = str(claims.get("tip_hash", ""))
            has_entry_fn = getattr(self.store, "has_entry", None)
            if existing is None:
                is_cross_service_ledger = True
            elif incoming_tip_hash and existing.tip_hash == incoming_tip_hash:
                # Sequential in-process handoff on the same ledger (zero extra queries).
                is_cross_service_ledger = False
            elif incoming_entry_id and callable(has_entry_fn):
                try:
                    is_cross_service_ledger = not await has_entry_fn(session_id, incoming_entry_id)
                except KestDeniedError as denied:
                    self._handle_store_denied(
                        tel,
                        span,
                        denied,
                        store_name="session_state",
                        fallback_entry_id=entry_id,
                        fallback_trace_id=trace_id,
                        event_kind="HandoffIn",
                        direction="inbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    )
                except Exception as exc:
                    raise self._annotate_store_exception(
                        tel,
                        span,
                        exc,
                        code=DenialCode.SESSION_STORE_UNAVAILABLE,
                        store_name="session_state",
                        entry_id=entry_id,
                        trace_id=trace_id,
                        event_kind="HandoffIn",
                        direction="inbound",
                        enforcement_mode=enf_mode,
                        manifest_id=bundle.manifest_digest,
                        bundle_epoch=bundle.bundle_epoch,
                        store_backend=store_backend,
                    ) from exc
            else:
                is_cross_service_ledger = False
            witnessed_peer = (
                {
                    "session_id": session_id,
                    "entry_id": incoming_entry_id,
                    "tip_hash": incoming_tip_hash,
                }
                if is_cross_service_ledger
                else None
            )
            extra_parents = (
                [witnessed_peer["tip_hash"]]
                if witnessed_peer is not None and witnessed_peer["tip_hash"]
                else None
            )
            try:
                commit_res, _, _ = await self.store.commit_handoff_or_return(
                    snap,
                    effect,
                    entry_signer,
                    now_utc,
                    entry_id=entry_id,
                    scope_id=scope_id,
                    action_kind="HandoffIn",
                    payload_sha256=payload_sha,
                    bundle_epoch=bundle.bundle_epoch,
                    revocation_epoch=bundle.revocation_epoch,
                    manifest_digest=bundle.manifest_digest,
                    enforcement_mode=enf_mode,
                    zone_to_coi=meta.zone_to_coi,
                    extra_parent_hashes=extra_parents,
                    witnessed_peer=witnessed_peer,
                    trace_id=trace_id,
                )
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name=store_backend,
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="HandoffIn",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.LEDGER_WRITE_FAILED,
                    store_name=store_backend,
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="HandoffIn",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            self._finalize_commit(
                tel,
                span,
                commit_res=commit_res,
                trace_id=trace_id,
                manifest_digest=bundle.manifest_digest,
                event_kind="HandoffIn",
                enforcement_mode=enf_mode,
                direction="inbound",
                store_backend=store_backend,
            )
            return KestSession(
                session_id=session_id,
                scope_id=scope_id,
                trace_id=trace_id,
                pinned_manifest_digest=bundle.manifest_digest,
            )

    async def commit_result_return(
        self,
        ring: BundleRing,
        local_agent_id: str,
        session: KestSession,
        parent_scope_id: str,
        quarantine_schema_id: str | None,
        payload: dict[str, Any] | None,
        entry_signer: EntrySigner,
        now_utc: int = 0,
        telemetry: KestTelemetry | None = None,
    ) -> CommitResult:
        tel = telemetry or KestTelemetry()
        with tel.start_eval_span() as (span, trace_id):
            entry_id = f"ent-{uuid.uuid4().hex[:24]}"
            payload_sha = _sha256_hex(
                kest_kernel.canonicalize_jcs(json.dumps(payload if payload is not None else {}))
            )
            store_backend = str(getattr(self.store, "backend_name", "unknown"))
            try:
                existing = await self.store.get_snapshot(
                    session.session_id, session.scope_id, now_utc
                )
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name="session_state",
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="ResultReturn",
                    direction="inbound",
                    enforcement_mode=ring.current_meta.agent_enforcement.get(
                        local_agent_id, "enforce"
                    ),
                    manifest_id=ring.current.manifest_digest,
                    bundle_epoch=ring.current.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.SESSION_STORE_UNAVAILABLE,
                    store_name="session_state",
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="ResultReturn",
                    direction="inbound",
                    enforcement_mode=ring.current_meta.agent_enforcement.get(
                        local_agent_id, "enforce"
                    ),
                    manifest_id=ring.current.manifest_digest,
                    bundle_epoch=ring.current.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            if existing is None:
                raise KestDeniedError(DenialCode.MANIFEST_CEILING_EXCEEDED, entry_id, trace_id)
            max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch
            bundle, meta = self._select_session_bundle(ring, existing, entry_id, trace_id)
            virtual_snap = _apply_inflight_to_virtual_snapshot(
                existing, local_agent_id, bundle, meta.zone_to_coi
            )
            enf_mode = str(
                virtual_snap["scope_limits"]
                .get(session.scope_id, {})
                .get("effective_limits", {})
                .get(
                    "enforcement_mode",
                    meta.agent_enforcement.get(local_agent_id, "enforce"),
                )
            )
            parent_rec = virtual_snap["scope_limits"].get(parent_scope_id, {})
            parent_eff = parent_rec.get("effective_limits", {})
            parent_agent_id = str(parent_rec.get("agent_id", "")) or local_agent_id
            chain_ids = [
                str(aid)
                for aid in parent_eff.get("lineage_chain", [parent_agent_id])
                if str(aid) in meta.agent_max_quarantined_returns
            ] or (
                [parent_agent_id] if parent_agent_id in meta.agent_max_quarantined_returns else []
            )
            max_q_ret = (
                min(meta.agent_max_quarantined_returns[aid] for aid in chain_ids)
                if chain_ids
                else None
            )
            max_q_bytes = (
                min(meta.agent_max_quarantined_bytes[aid] for aid in chain_ids)
                if chain_ids
                else None
            )
            event_json = json.dumps(
                {
                    "kind": "ResultReturn",
                    "entry_id": entry_id,
                    "parent_scope_id": parent_scope_id,
                    "child_scope_id": session.scope_id,
                    "quarantine_schema_id": quarantine_schema_id,
                    "payload_json": payload,
                }
            )
            effect = bundle.evaluate(
                now_utc,
                json.dumps(virtual_snap),
                event_json,
                json.dumps({"max_bundle_epoch": max_be, "max_revocation_epoch": max_re}),
            )
            try:
                commit_res, _, _ = await self.store.commit_handoff_or_return(
                    existing,
                    effect,
                    entry_signer,
                    now_utc,
                    entry_id=entry_id,
                    scope_id=session.scope_id,
                    action_kind="ResultReturn",
                    payload_sha256=payload_sha,
                    bundle_epoch=bundle.bundle_epoch,
                    revocation_epoch=bundle.revocation_epoch,
                    manifest_digest=bundle.manifest_digest,
                    enforcement_mode=enf_mode,
                    zone_to_coi=meta.zone_to_coi,
                    trace_id=trace_id,
                    max_quarantined_returns=max_q_ret,
                    max_quarantined_return_bytes=max_q_bytes,
                )
            except KestDeniedError as denied:
                self._handle_store_denied(
                    tel,
                    span,
                    denied,
                    store_name=store_backend,
                    fallback_entry_id=entry_id,
                    fallback_trace_id=trace_id,
                    event_kind="ResultReturn",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                )
            except Exception as exc:
                raise self._annotate_store_exception(
                    tel,
                    span,
                    exc,
                    code=DenialCode.LEDGER_WRITE_FAILED,
                    store_name=store_backend,
                    entry_id=entry_id,
                    trace_id=trace_id,
                    event_kind="ResultReturn",
                    direction="inbound",
                    enforcement_mode=enf_mode,
                    manifest_id=bundle.manifest_digest,
                    bundle_epoch=bundle.bundle_epoch,
                    store_backend=store_backend,
                ) from exc
            q_outcome = (
                "rejected"
                if commit_res.decision == "Deny"
                else ("quarantined" if quarantine_schema_id is not None else "raw_propagated")
            )
            self._finalize_commit(
                tel,
                span,
                commit_res=commit_res,
                trace_id=trace_id,
                manifest_digest=bundle.manifest_digest,
                event_kind="ResultReturn",
                enforcement_mode=enf_mode,
                direction="inbound",
                quarantine_outcome=q_outcome,
                store_backend=store_backend,
            )
            return commit_res
