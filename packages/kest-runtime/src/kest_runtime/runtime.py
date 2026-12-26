from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any

import kest_kernel
from kest_kernel import CompiledBundle, DenialCode

from kest_runtime._buffer import _ResponseBufferBudget
from kest_runtime.coordinator import (
    BundleMetadata,
    CoalescedCommitCoordinator,
    CommitCoordinator,
    McpCallPermitContext,
    make_entry_signer,
    make_segment_signer,
    parse_bundle_metadata,
)
from kest_runtime.errors import KestDeniedError, parse_kernel_value_error
from kest_runtime.identity.base import IdentityVerifier
from kest_runtime.identity.pop import LocalKeyPopVerifier
from kest_runtime.otel import KestTelemetry
from kest_runtime.permit import ExecutionPermit, active_permit_scope
from kest_runtime.session import KestSession, SignerConfig, ToolSpec
from kest_runtime.steering import freeze_initial_tools
from kest_runtime.stores.base import EntrySigner


class BundleRing:
    """Two-slot immutable CompiledBundle ring supporting zero-downtime epoch upgrades."""

    def __init__(
        self,
        trust_bundle_json: str,
        current: CompiledBundle,
        current_meta: BundleMetadata,
        previous: CompiledBundle | None = None,
        previous_meta: BundleMetadata | None = None,
    ) -> None:
        self.trust_bundle_json = trust_bundle_json
        self.current = current
        self.current_meta = current_meta
        self.previous = previous
        self.previous_meta = previous_meta

    def rotate(self, new_bundle: CompiledBundle, new_meta: BundleMetadata) -> None:
        if (
            new_bundle.revocation_epoch < self.current.revocation_epoch
            or new_bundle.bundle_epoch < self.current.bundle_epoch
        ):
            raise KestDeniedError(
                DenialCode.BUNDLE_ROLLBACK_DETECTED,
                "",
                "0" * 32,
                "bundle epoch or revocation epoch rollback rejected",
            )
        if new_bundle.revocation_epoch > self.current.revocation_epoch:
            self.previous = None
            self.previous_meta = None
        else:
            self.previous = self.current
            self.previous_meta = self.current_meta
        self.current = new_bundle
        self.current_meta = new_meta

    def select_for_digest(
        self, manifest_digest: str
    ) -> tuple[CompiledBundle, BundleMetadata] | None:
        if self.current.manifest_digest == manifest_digest:
            return self.current, self.current_meta
        if (
            self.previous is not None
            and self.previous_meta is not None
            and self.previous.manifest_digest == manifest_digest
        ):
            return self.previous, self.previous_meta
        return None


class KestRuntime:
    """Primary production Python SDK entrypoint for Kest v2 contextual policy enforcement."""

    def __init__(
        self,
        *,
        ring: BundleRing,
        agent_id: str,
        workload_signer: SignerConfig,
        ledger_signer: SignerConfig,
        coordinator: CommitCoordinator,
        identity_verifier: IdentityVerifier | None = None,
        clock: Callable[[], int] | None = None,
        worker_instance_id: str = "kest-worker",
        max_concurrent_response_buffer_bytes: int = 33_554_432,
        telemetry: KestTelemetry | None = None,
        bind_store_identity: bool = True,
    ) -> None:
        self.ring = ring
        self.agent_id = agent_id
        self.workload_signer = workload_signer
        self.ledger_signer = ledger_signer
        self.coordinator = coordinator
        self.identity_verifier: IdentityVerifier = identity_verifier or LocalKeyPopVerifier(
            workload_signer
        )
        self.clock = clock or (lambda: int(time.time()))
        self.worker_instance_id = worker_instance_id
        self.max_concurrent_response_buffer_bytes = max_concurrent_response_buffer_bytes
        self.telemetry = telemetry or KestTelemetry()
        self._entry_signer: EntrySigner = make_entry_signer(ledger_signer)
        self._buffer_budget = _ResponseBufferBudget(max_concurrent_response_buffer_bytes)
        store = getattr(coordinator, "store", None)
        if bind_store_identity and store is not None:
            configure_identity = getattr(store, "configure_identity", None)
            if callable(configure_identity):
                configure_identity(
                    agent_id=self.agent_id,
                    worker_instance_id=self.worker_instance_id,
                    clock=clock,
                )
            set_segment_signer = getattr(store, "set_segment_signer", None)
            if callable(set_segment_signer):
                set_segment_signer(make_segment_signer(ledger_signer))

    @classmethod
    def from_bundle(
        cls,
        trust_bundle_json: str,
        manifest_jws: str,
        policy_jws: str,
        *,
        agent_id: str,
        workload_signer: SignerConfig,
        ledger_signer: SignerConfig,
        coordinator: CommitCoordinator,
        identity_verifier: IdentityVerifier | None = None,
        previous_manifest_jws: str | None = None,
        previous_policy_jws: str | None = None,
        clock: Callable[[], int] | None = None,
        worker_instance_id: str = "kest-worker",
        max_concurrent_response_buffer_bytes: int = 33_554_432,
        telemetry: KestTelemetry | None = None,
        bind_store_identity: bool = True,
    ) -> KestRuntime:
        now_utc = (clock or (lambda: int(time.time())))()
        tel = telemetry or KestTelemetry()
        try:
            current = kest_kernel.CompiledBundle.from_bundles(
                trust_bundle_json, manifest_jws, policy_jws, now_utc
            )
            current.charter_effective_limits_json(agent_id)
        except ValueError as exc:
            code, msg = parse_kernel_value_error(exc)
            raise KestDeniedError(code, "", "0" * 32, msg) from exc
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
                try:
                    previous.charter_effective_limits_json(agent_id)
                except ValueError as exc:
                    code, msg = parse_kernel_value_error(exc)
                    raise KestDeniedError(code, "", "0" * 32, msg) from exc
                previous_meta = parse_bundle_metadata(previous_manifest_jws, previous)

        ring = BundleRing(trust_bundle_json, current, current_meta, previous, previous_meta)
        return cls(
            ring=ring,
            agent_id=agent_id,
            workload_signer=workload_signer,
            ledger_signer=ledger_signer,
            coordinator=coordinator,
            identity_verifier=identity_verifier,
            clock=clock,
            worker_instance_id=worker_instance_id,
            max_concurrent_response_buffer_bytes=max_concurrent_response_buffer_bytes,
            telemetry=tel,
            bind_store_identity=bind_store_identity,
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
        new_meta = parse_bundle_metadata(manifest_jws, new_bundle)
        self.ring.rotate(new_bundle, new_meta)

    def new_session(self, session_id: str | None = None) -> KestSession:
        return KestSession(
            session_id=session_id or f"sess-{max(0, int(self.clock())):010d}-{uuid.uuid4().hex}"
        )

    @asynccontextmanager
    async def guard(
        self,
        session: KestSession,
        tool_id: str,
        args: dict[str, Any],
        *,
        target_aud: str | None = None,
        normalized_request_sha256: str | None = None,
        approval_jws: str | None = None,
        mcp_envelope: bool = False,
    ) -> AsyncIterator[ExecutionPermit]:
        now_utc = self.clock()
        active_bundle_box: list[tuple[CompiledBundle, BundleMetadata, str | None]] = []

        def _make_inspector(
            bundle: CompiledBundle, meta: BundleMetadata, pre_scoped_zone: str | None
        ) -> Any:
            active_bundle_box.append((bundle, meta, pre_scoped_zone))

            async def _inspect(response_bytes: bytes, *, receipt_jws: str | None = None) -> Any:
                committed_via_coordinator = False
                try:
                    with self._buffer_budget.acquire(
                        len(response_bytes),
                        entry_id=ctx.permit.entry_id,
                        trace_id=ctx.permit.trace_id,
                    ):
                        committed_via_coordinator = True
                        return await self.coordinator.commit_tool_response(
                            bundle,
                            meta,
                            session,
                            ctx.permit,
                            tool_id,
                            self._entry_signer,
                            response_bytes,
                            now_utc=self.clock(),
                            telemetry=self.telemetry,
                            local_agent_id=self.agent_id,
                            pre_scoped_zone=pre_scoped_zone,
                            receipt_jws=receipt_jws,
                            mcp_envelope=mcp_envelope,
                        )
                except KestDeniedError as exc:
                    if (
                        not committed_via_coordinator
                        and exc.code == DenialCode.RESPONSE_SIZE_EXCEEDED
                        and ctx.permit.remote_aud is not None
                    ):
                        await self.coordinator.commit_tool_response(
                            bundle,
                            meta,
                            session,
                            ctx.permit,
                            tool_id,
                            self._entry_signer,
                            b"",
                            now_utc=self.clock(),
                            telemetry=self.telemetry,
                            local_agent_id=self.agent_id,
                            pre_scoped_zone=pre_scoped_zone,
                            receipt_jws=None,
                        )
                    raise

            return _inspect

        ctx = await self.coordinator.execute_tool_call(
            self.ring,
            self.agent_id,
            session,
            tool_id,
            args,
            target_aud,
            self._entry_signer,
            normalized_request_sha256=normalized_request_sha256,
            approval_jws=approval_jws,
            now_utc=now_utc,
            telemetry=self.telemetry,
            response_inspector_factory=_make_inspector,
            lineage_signer=self.workload_signer,
        )
        bundle, meta, pre_scoped_zone = active_bundle_box[0]
        body_succeeded = False
        try:
            with active_permit_scope(ctx.permit):
                yield ctx.permit
            body_succeeded = True
        except Exception as orig_exc:
            if (
                ctx.permit.remote_aud is not None
                and ctx.permit.bound_pop_jti is not None
                and not ctx.permit.response_outcome_committed
            ):
                # Post-dispatch exception on remote tool commits RECEIPT_MISSING immediately
                # before re-raising the original error with the denial chained as __cause__.
                try:
                    await self.coordinator.commit_tool_response(
                        bundle,
                        meta,
                        session,
                        ctx.permit,
                        tool_id,
                        self._entry_signer,
                        b"",
                        now_utc=self.clock(),
                        telemetry=self.telemetry,
                        local_agent_id=self.agent_id,
                        pre_scoped_zone=pre_scoped_zone,
                        receipt_jws=None,
                    )
                except KestDeniedError as denial_exc:
                    raise orig_exc from denial_exc
            raise
        finally:
            ctx.permit.retire()

        if body_succeeded and not ctx.permit.response_outcome_committed:
            # On remote tools, missing receipt always fails closed with RECEIPT_MISSING + worst-case folding.
            await self.coordinator.commit_tool_response(
                bundle,
                meta,
                session,
                ctx.permit,
                tool_id,
                self._entry_signer,
                b"",
                now_utc=self.clock(),
                telemetry=self.telemetry,
                local_agent_id=self.agent_id,
                pre_scoped_zone=pre_scoped_zone,
                receipt_jws=None,
            )

    @asynccontextmanager
    async def guard_mcp_call(
        self,
        tool_id: str,
        clean_args: dict[str, Any],
        *,
        lineage_jws: str,
        pop_jws: str,
        approval_jws: str | None = None,
        req_sha: str,
    ) -> AsyncIterator[McpCallPermitContext]:
        now_utc = self.clock()
        receipt_out_box: list[str | None] = []

        def _make_mcp_inspector(
            bundle: CompiledBundle,
            meta: BundleMetadata,
            pre_scoped_zone: str | None,
            base_claims_json: str,
            server_session: KestSession,
        ) -> Any:
            async def _inspect(response_bytes: bytes, *, receipt_jws: str | None = None) -> Any:
                with self._buffer_budget.acquire(
                    len(response_bytes),
                    entry_id=ctx.commit.entry_id,
                    trace_id="",
                ):
                    try:
                        return await self.coordinator.commit_tool_response(
                            bundle,
                            meta,
                            server_session,
                            ctx.permit,  # type: ignore[arg-type]
                            tool_id,
                            self._entry_signer,
                            response_bytes,
                            now_utc=self.clock(),
                            telemetry=self.telemetry,
                            local_agent_id=self.agent_id,
                            pre_scoped_zone=pre_scoped_zone,
                            action_kind="McpCall",
                            receipt_jws=receipt_jws,
                            receipt_claims_out_json=base_claims_json,
                            workload_signer=self.workload_signer,
                            receipt_out_box=receipt_out_box,
                        )
                    finally:
                        if receipt_out_box:
                            object.__setattr__(ctx, "signed_receipt", receipt_out_box[-1])

            return _inspect

        ctx = await self.coordinator.execute_mcp_call(
            self.ring,
            self.agent_id,
            tool_id,
            clean_args,
            lineage_jws,
            pop_jws,
            approval_jws,
            req_sha,
            self._entry_signer,
            self.workload_signer,
            now_utc=now_utc,
            telemetry=self.telemetry,
            response_inspector_factory=_make_mcp_inspector,
        )
        try:
            yield ctx
        finally:
            if ctx.permit is not None:
                ctx.permit.retire()
            if receipt_out_box:
                object.__setattr__(ctx, "signed_receipt", receipt_out_box[-1])

    async def handoff_out(
        self,
        session: KestSession,
        *,
        child_scope_id: str,
        subject_agent_id: str | None = None,
        ephemeral_bounds: dict[str, Any] | None = None,
    ) -> str:
        return await self.coordinator.commit_handoff_out(
            self.ring,
            self.agent_id,
            session,
            child_scope_id,
            self._entry_signer,
            self.workload_signer,
            subject_agent_id=subject_agent_id,
            ephemeral_bounds=ephemeral_bounds,
            now_utc=self.clock(),
            telemetry=self.telemetry,
        )

    async def handoff_in(
        self,
        *,
        target_aud: str,
        request_sha256: str,
        lineage_jws: str,
        pop_jws: str,
    ) -> KestSession:
        return await self.coordinator.commit_handoff_in(
            self.ring,
            self.agent_id,
            target_aud,
            request_sha256,
            lineage_jws,
            pop_jws,
            self._entry_signer,
            now_utc=self.clock(),
            telemetry=self.telemetry,
        )

    async def result_return(
        self,
        child_session: KestSession,
        *,
        parent_scope_id: str,
        quarantine_schema_id: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        await self.coordinator.commit_result_return(
            self.ring,
            self.agent_id,
            child_session,
            parent_scope_id,
            quarantine_schema_id,
            payload,
            self._entry_signer,
            now_utc=self.clock(),
            telemetry=self.telemetry,
        )

    def freeze_initial_tools(
        self,
        session: KestSession,
        tools: Sequence[ToolSpec],
    ) -> tuple[ToolSpec, ...]:
        allowed = self.ring.current_meta.agent_allowed_tools.get(self.agent_id)
        return freeze_initial_tools(session, tools, allowed)


__all__ = ["BundleRing", "CoalescedCommitCoordinator", "KestRuntime"]
