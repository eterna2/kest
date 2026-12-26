from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager

from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError


class _ResponseBufferBudget:
    """Thread-safe in-flight response byte budget shared across runtimes."""

    def __init__(self, max_bytes: int) -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._in_flight = 0

    @contextmanager
    def acquire(
        self,
        num_bytes: int,
        *,
        entry_id: str = "",
        trace_id: str = "",
    ) -> Iterator[None]:
        if num_bytes < 0:
            raise ValueError(f"num_bytes must be non-negative, got {num_bytes!r}")
        with self._lock:
            if num_bytes > self.max_bytes or self._in_flight + num_bytes > self.max_bytes:
                raise KestDeniedError(
                    DenialCode.RESPONSE_SIZE_EXCEEDED,
                    entry_id,
                    trace_id,
                    "concurrent response buffer budget exceeded",
                )
            self._in_flight += num_bytes
        try:
            yield
        finally:
            with self._lock:
                self._in_flight -= num_bytes
