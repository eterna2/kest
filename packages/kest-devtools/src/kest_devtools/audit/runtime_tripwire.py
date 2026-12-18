from __future__ import annotations

import asyncio
import functools
import os
import socket
import sys
import sysconfig
import threading
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from pathlib import Path
from types import FrameType
from typing import Any

import pytest
from kest_kernel import DenialCode
from kest_runtime._internal_io import _KEST_INTERNAL_IO
from kest_runtime.errors import KestDeniedError
from kest_runtime.permit import PermitState, get_active_permit

_IN_HOOK: ContextVar[bool] = ContextVar("_KEST_TRIPWIRE_REENTRY", default=False)
_HOOK_LOCK = threading.Lock()
_HOOK_INSTALLED = False
_PATCHES_INSTALLED = False
# Process-wide active counter inside pytest_runtest_call so spawned Thread/Executor workers
# inside a test cannot bypass the tripwire by starting with a fresh ContextVar copy.
_ACTIVE_TEST_DEPTH = 0
_THREAD_STATE = threading.local()
_THREAD_VIOLATIONS: list[TripwireViolationError] = []

_STDLIB_DIRS: tuple[Path, ...] = tuple(
    p
    for p in {
        Path(sysconfig.get_path("stdlib")).resolve(),
        Path(sysconfig.get_path("platstdlib")).resolve(),
    }
    if str(p)
)

_TRAPPED_EVENTS: frozenset[str] = frozenset(
    {
        "urllib.Request",
        "http.client.connect",
        "socket.connect",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyname_ex",
        "socket.getnameinfo",
        "subprocess.Popen",
        "_winapi.CreateProcess",
        "os.posix_spawn",
        "os.system",
        "os.exec",
        "os.spawn",
        "os.fork",
    }
)

_DIRECT_BYPASS_ONLY_EVENTS: frozenset[str] = frozenset(
    {
        "urllib.Request",
        "http.client.connect",
    }
)


class TripwireViolationError(KestDeniedError):
    """KestDeniedError whose string form exposes the exact unwrapped file:line location."""

    def __str__(self) -> str:
        return self.detail or super().__str__()


def _resolve_frame_path(filename: str) -> Path | None:
    if not filename or filename.startswith("<"):
        return None
    try:
        return Path(filename).resolve()
    except OSError:
        return None


def _is_under_any(path: Path | None, roots: tuple[Path, ...]) -> bool:
    if path is None:
        return False
    for root in roots:
        if path == root or root in path.parents:
            return True
    return False


def _is_asyncio_internal_socketpair(event: str) -> bool:
    """Exempt genuine CPython stdlib `socketpair()` / asyncio self-pipe setup only."""
    if event != "socket.connect":
        return False
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        code = frame.f_code
        resolved = _resolve_frame_path(code.co_filename)
        if _is_under_any(resolved, _STDLIB_DIRS) and resolved is not None:
            rel_posix = ""
            for std in _STDLIB_DIRS:
                if std in resolved.parents:
                    rel_posix = resolved.relative_to(std).as_posix()
                    break
            if (
                rel_posix == "socket.py" and code.co_name in ("socketpair", "_fallback_socketpair")
            ) or (
                rel_posix
                in (
                    "asyncio/windows_utils.py",
                    "asyncio/selector_events.py",
                    "asyncio/proactor_events.py",
                    "asyncio/base_events.py",
                )
                and code.co_name in ("socketpair", "_make_self_pipe")
            ):
                return True
        frame = frame.f_back
    return False


def _locate_user_caller() -> str:
    """Locate the outermost relevant user/test source file:line across POSIX and Windows paths."""
    frame: FrameType | None = sys._getframe(2)
    fallback = "<unknown>:0"
    this_file = Path(__file__).resolve()
    while frame is not None:
        fname = frame.f_code.co_filename
        resolved = _resolve_frame_path(fname)
        norm = (str(resolved) if resolved is not None else fname).replace("\\", "/")
        is_internal = (
            fname.startswith("<")
            or resolved == this_file
            or _is_under_any(resolved, _STDLIB_DIRS)
            or "/site-packages/" in norm
            or "/dist-packages/" in norm
        )
        if not is_internal:
            loc = f"{fname}:{frame.f_lineno}"
            if fallback == "<unknown>:0":
                fallback = loc
            if not Path(fname).name.startswith("test_"):
                return loc
        frame = frame.f_back
    return fallback


def _is_tripwire_active() -> bool:
    return _ACTIVE_TEST_DEPTH > 0


def _has_valid_active_permit() -> bool:
    permit = get_active_permit()
    if permit is None or permit.state == PermitState.RETIRED:
        return False
    return bool(getattr(permit, "_intent_flushed", False))


def _raise_violation(detail_event: str) -> TripwireViolationError:
    caller_loc = _locate_user_caller()
    return TripwireViolationError(
        DenialCode.EXECUTION_PERMIT_MISSING,
        "",
        "0" * 32,
        f"EXECUTION_PERMIT_MISSING ({caller_loc}): unpermitted {detail_event}",
    )


def _audit_hook(event: str, _args: tuple[Any, ...]) -> None:
    if event not in _TRAPPED_EVENTS:
        return
    if not _is_tripwire_active() or _IN_HOOK.get():
        return
    token = _IN_HOOK.set(True)
    try:
        if _KEST_INTERNAL_IO.get():
            return
        if event == "socket.getaddrinfo" and getattr(_THREAD_STATE, "allow_getaddrinfo", False):
            return
        if event not in _DIRECT_BYPASS_ONLY_EVENTS and _has_valid_active_permit():
            return
        if _is_asyncio_internal_socketpair(event):
            return
        raise _raise_violation(event)
    finally:
        _IN_HOOK.reset(token)


def _trampoline_getaddrinfo(
    host: Any,
    port: Any,
    family: int,
    type_: int,
    proto: int,
    flags: int,
) -> list[Any]:
    prev = getattr(_THREAD_STATE, "allow_getaddrinfo", False)
    _THREAD_STATE.allow_getaddrinfo = True
    try:
        return socket.getaddrinfo(host, port, family, type_, proto, flags)
    finally:
        _THREAD_STATE.allow_getaddrinfo = prev


def _wrap_loop_method(loop_cls: type[Any], method_name: str, event_label: str) -> None:
    orig = getattr(loop_cls, method_name, None)
    if orig is None or getattr(orig, "_kest_tripwire_patched", False):
        return

    async def _guarded(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_tripwire_active() and not _KEST_INTERNAL_IO.get() and not _has_valid_active_permit():
            raise _raise_violation(event_label)
        return await orig(self, *args, **kwargs)

    _guarded._kest_tripwire_patched = True  # type: ignore[attr-defined]
    setattr(loop_cls, method_name, _guarded)


def _wrap_sync_method(cls: type[Any], method_name: str, event_label: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None or getattr(orig, "_kest_tripwire_patched", False):
        return

    def _guarded(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_tripwire_active() and not _KEST_INTERNAL_IO.get() and not _has_valid_active_permit():
            raise _raise_violation(event_label)
        return orig(self, *args, **kwargs)

    _guarded._kest_tripwire_patched = True  # type: ignore[attr-defined]
    setattr(cls, method_name, _guarded)


def _install_async_and_httpcore_guards() -> None:
    """Trap Windows Proactor/Selector async socket egress and preserve ContextVar permits on DNS."""
    global _PATCHES_INSTALLED
    if _PATCHES_INSTALLED:
        return

    from asyncio import selector_events

    loop_classes: list[type[Any]] = [
        asyncio.BaseEventLoop,
        selector_events.BaseSelectorEventLoop,
    ]
    try:
        from asyncio import proactor_events
    except ImportError:
        proactor_events = None  # type: ignore[assignment]
    if proactor_events is not None:
        loop_classes.append(proactor_events.BaseProactorEventLoop)
        dgram_cls = getattr(proactor_events, "_ProactorDatagramTransport", None)
        if dgram_cls is not None:
            _wrap_sync_method(dgram_cls, "sendto", "asyncio._ProactorDatagramTransport.sendto")

    try:
        from asyncio import windows_events
    except ImportError:
        windows_events = None  # type: ignore[assignment]
    if windows_events is not None:
        iocp_cls = getattr(windows_events, "IocpProactor", None)
        if iocp_cls is not None:
            _wrap_sync_method(iocp_cls, "sendto", "asyncio.IocpProactor.sendto")
            _wrap_sync_method(iocp_cls, "connect", "asyncio.IocpProactor.connect")

    for loop_cls in loop_classes:
        _wrap_loop_method(loop_cls, "sock_connect", "asyncio.sock_connect")
        _wrap_loop_method(loop_cls, "sock_sendto", "asyncio.sock_sendto")
    _wrap_loop_method(
        asyncio.BaseEventLoop, "create_datagram_endpoint", "asyncio.create_datagram_endpoint"
    )

    base_loop = asyncio.BaseEventLoop

    orig_getaddrinfo = base_loop.getaddrinfo
    if not getattr(orig_getaddrinfo, "_kest_tripwire_patched", False):

        async def _guarded_getaddrinfo(
            self: asyncio.BaseEventLoop,
            host: Any,
            port: Any,
            *,
            family: int = 0,
            type: int = 0,
            proto: int = 0,
            flags: int = 0,
        ) -> list[Any]:
            if _is_tripwire_active():
                if not _KEST_INTERNAL_IO.get() and not _has_valid_active_permit():
                    raise _raise_violation("asyncio.getaddrinfo")
                return await self.run_in_executor(
                    None,
                    functools.partial(
                        _trampoline_getaddrinfo, host, port, family, type, proto, flags
                    ),
                )
            return await orig_getaddrinfo(
                self, host, port, family=family, type=type, proto=proto, flags=flags
            )

        _guarded_getaddrinfo._kest_tripwire_patched = True  # type: ignore[attr-defined]
        base_loop.getaddrinfo = _guarded_getaddrinfo  # type: ignore[method-assign]

    try:
        import httpcore
    except ImportError:
        _PATCHES_INSTALLED = True
        return

    orig_hc_async = httpcore.AsyncConnectionPool.handle_async_request
    if not getattr(orig_hc_async, "_kest_tripwire_patched", False):

        async def _guarded_hc_async(
            self: httpcore.AsyncConnectionPool, request: httpcore.Request
        ) -> httpcore.Response:
            if (
                _is_tripwire_active()
                and not _KEST_INTERNAL_IO.get()
                and not _has_valid_active_permit()
            ):
                raise _raise_violation("httpcore.handle_async_request")
            return await orig_hc_async(self, request)

        _guarded_hc_async._kest_tripwire_patched = True  # type: ignore[attr-defined]
        httpcore.AsyncConnectionPool.handle_async_request = _guarded_hc_async  # type: ignore[method-assign]

    orig_hc_sync = httpcore.ConnectionPool.handle_request
    if not getattr(orig_hc_sync, "_kest_tripwire_patched", False):

        def _guarded_hc_sync(
            self: httpcore.ConnectionPool, request: httpcore.Request
        ) -> httpcore.Response:
            if (
                _is_tripwire_active()
                and not _KEST_INTERNAL_IO.get()
                and not _has_valid_active_permit()
            ):
                raise _raise_violation("httpcore.handle_request")
            return orig_hc_sync(self, request)

        _guarded_hc_sync._kest_tripwire_patched = True  # type: ignore[attr-defined]
        httpcore.ConnectionPool.handle_request = _guarded_hc_sync  # type: ignore[method-assign]

    _PATCHES_INSTALLED = True


def ensure_tripwire_installed() -> None:
    global _HOOK_INSTALLED
    with _HOOK_LOCK:
        if not _HOOK_INSTALLED:
            sys.addaudithook(_audit_hook)
            _HOOK_INSTALLED = True
        _install_async_and_httpcore_guards()


def pytest_configure(config: Any) -> None:
    del config
    ensure_tripwire_installed()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: Any) -> Iterator[None]:
    global _ACTIVE_TEST_DEPTH
    del item
    ensure_tripwire_installed()
    orig_excepthook: Callable[[Any], Any] = threading.excepthook
    outer_depth = False
    with _HOOK_LOCK:
        _ACTIVE_TEST_DEPTH += 1
        outer_depth = _ACTIVE_TEST_DEPTH == 1
        if outer_depth:
            _THREAD_VIOLATIONS.clear()

    def _capture_thread_exc(args: threading.ExceptHookArgs) -> None:
        if isinstance(args.exc_value, TripwireViolationError):
            with _HOOK_LOCK:
                _THREAD_VIOLATIONS.append(args.exc_value)
            return
        orig_excepthook(args)

    if outer_depth:
        threading.excepthook = _capture_thread_exc
    try:
        outcome: Any = yield
        if outer_depth:
            with _HOOK_LOCK:
                pending = _THREAD_VIOLATIONS[0] if _THREAD_VIOLATIONS else None
            if pending is not None and outcome.excinfo is None:
                outcome.force_exception(pending)
    finally:
        with _HOOK_LOCK:
            _ACTIVE_TEST_DEPTH = max(0, _ACTIVE_TEST_DEPTH - 1)
            if outer_depth:
                _THREAD_VIOLATIONS.clear()
        if outer_depth:
            threading.excepthook = orig_excepthook


_ = os  # keep module reference explicit
