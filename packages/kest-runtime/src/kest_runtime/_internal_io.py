from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_KEST_INTERNAL_IO: ContextVar[bool] = ContextVar("_KEST_INTERNAL_IO", default=False)


@contextmanager
def internal_io_scope() -> Iterator[None]:
    token = _KEST_INTERNAL_IO.set(True)
    try:
        yield
    finally:
        _KEST_INTERNAL_IO.reset(token)
