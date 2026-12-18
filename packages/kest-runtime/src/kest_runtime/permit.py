from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from enum import StrEnum
from typing import TYPE_CHECKING

from kest_kernel import DenialCode, ExecutionPermitSpec

from kest_runtime.errors import KestDeniedError

if TYPE_CHECKING:
    from kest_runtime.stores.base import ResponseGateResult


class PermitState(StrEnum):
    ISSUED = "Issued"
    DISPATCHING = "Dispatching"
    RETIRED = "Retired"


_ACTIVE_PERMIT: ContextVar[ExecutionPermit | None] = ContextVar("_ACTIVE_PERMIT", default=None)

ResponseInspector = Callable[[bytes], Awaitable["ResponseGateResult"]]


class ExecutionPermit:
    """Single-dispatch execution permit bound to a flushed write-ahead INTENT."""

    def __init__(
        self,
        spec: ExecutionPermitSpec,
        entry_id: str,
        trace_id: str,
        inspector: ResponseInspector | None = None,
        *,
        is_two_phase: bool = False,
        manifest_digest: str = "",
    ) -> None:
        self.spec = spec
        self.entry_id = entry_id
        self.trace_id = trace_id
        self._inspector = inspector
        self.is_two_phase = is_two_phase
        self.manifest_digest = manifest_digest
        self._lock = threading.Lock()
        self._state = PermitState.ISSUED
        self._intent_flushed = False
        self._response_inspected = False
        self._response_outcome_committed = False

    @property
    def state(self) -> PermitState:
        with self._lock:
            return self._state

    @property
    def response_inspected(self) -> bool:
        with self._lock:
            return self._response_inspected

    @property
    def response_outcome_committed(self) -> bool:
        with self._lock:
            return self._response_outcome_committed

    def mark_intent_flushed(self, entry_id: str) -> None:
        with self._lock:
            if entry_id != self.entry_id:
                raise KestDeniedError(
                    DenialCode.EXECUTION_PERMIT_MISSING,
                    self.entry_id,
                    self.trace_id,
                    "intent entry_id mismatch on permit flush",
                )
            self._intent_flushed = True

    def transition_dispatching(self) -> None:
        with self._lock:
            if not self._intent_flushed or self._state != PermitState.ISSUED:
                raise KestDeniedError(
                    DenialCode.EXECUTION_PERMIT_MISSING,
                    self.entry_id,
                    self.trace_id,
                    f"invalid permit transition from state={self._state.value}",
                )
            self._state = PermitState.DISPATCHING

    def retire(self) -> None:
        with self._lock:
            if self._state in (PermitState.ISSUED, PermitState.DISPATCHING):
                self._state = PermitState.RETIRED

    def is_active_issued(self) -> bool:
        with self._lock:
            return self._intent_flushed and self._state == PermitState.ISSUED

    def mark_response_outcome_committed(self) -> None:
        with self._lock:
            self._response_outcome_committed = True

    async def inspect_response(self, response_bytes: bytes) -> ResponseGateResult:
        with self._lock:
            if not self._intent_flushed:
                raise KestDeniedError(
                    DenialCode.EXECUTION_PERMIT_MISSING,
                    self.entry_id,
                    self.trace_id,
                    "cannot inspect response without flushed intent",
                )
            if self._state != PermitState.RETIRED:
                self._state = PermitState.RETIRED
            inspector = self._inspector
        if inspector is None:
            raise RuntimeError("ExecutionPermit has no attached response inspector")
        result = await inspector(response_bytes)
        with self._lock:
            self._response_inspected = True
            self._response_outcome_committed = True
        return result


def get_active_permit() -> ExecutionPermit | None:
    return _ACTIVE_PERMIT.get()


@contextmanager
def active_permit_scope(permit: ExecutionPermit) -> Iterator[None]:
    token = _ACTIVE_PERMIT.set(permit)
    try:
        yield
    finally:
        _ACTIVE_PERMIT.reset(token)
