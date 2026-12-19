from __future__ import annotations

import ipaddress
import socket
import threading
from collections.abc import Awaitable, Callable, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
import kest_kernel
from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError
from kest_runtime.permit import ExecutionPermit, get_active_permit

AsyncHostResolver = Callable[[str, int], Awaitable[Sequence[str]]]

_PINNED_TARGET: ContextVar[tuple[str, str] | None] = ContextVar("_PINNED_TARGET", default=None)

_ZERO_NET = ipaddress.IPv4Network("0.0.0.0/8")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_ip_allowed(ip_str: str, *, allow_private_egress: bool) -> bool:
    """Validate resolved IP against SSRF blocklist (loopback/link-local/0.0.0.0/8/CGNAT/::ffff:*)."""
    clean = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return False

    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address) and (addr in _ZERO_NET or addr in _CGNAT_NET):
        return False

    return not (addr.is_private and not allow_private_egress)


async def default_resolver(host: str, port: int) -> list[str]:
    import asyncio

    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0])
        if ip not in ips:
            ips.append(ip)
    return ips


class _PinnedIpNetworkBackend(httpcore.AnyIOBackend):
    """Connects TCP directly to pre-validated pinned IP while preserving TLS SNI / Host header."""

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = host.encode("idna").decode("ascii").lower()
        pinned = _PINNED_TARGET.get()
        if pinned is None or pinned[0] != norm_host:
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                "",
                "0" * 32,
                f"missing or mismatched pinned IP target for '{norm_host}'",
            )
        return await super().connect_tcp(
            pinned[1],
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


@contextmanager
def _pinned_target_scope(host: str, ip: str) -> Any:
    norm_host = host.encode("idna").decode("ascii").lower()
    tok = _PINNED_TARGET.set((norm_host, ip))
    try:
        yield
    finally:
        _PINNED_TARGET.reset(tok)


def _extract_request_parts(request: httpx.Request, body: bytes) -> tuple[str, str, str, bytes]:
    url = urlsplit(str(request.url))
    scheme = url.scheme.lower()
    raw_host = url.hostname or ""
    norm_host = raw_host.encode("idna").decode("ascii").lower() if raw_host else ""
    host_part = f"[{norm_host}]" if ":" in norm_host else norm_host
    port = url.port
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        origin = f"{scheme}://{host_part}"
    else:
        origin = f"{scheme}://{host_part}:{port}"
    path = url.path or "/"
    path_query = f"{path}?{url.query}" if url.query else path
    return request.method.upper(), origin, path_query, body


class KestAsyncTransport(httpx.AsyncBaseTransport):
    """Fail-closed HTTPX AsyncBaseTransport enforcing active permits, SSRF pinning, and response caps."""

    def __init__(
        self,
        runtime: Any,
        *,
        inner_transport: httpx.AsyncBaseTransport | None = None,
        resolver: AsyncHostResolver | None = None,
    ) -> None:
        self.runtime = runtime
        self._inner_transport = inner_transport
        self._resolver: AsyncHostResolver = resolver or default_resolver
        self._buffer_lock = threading.Lock()
        self._backend = _PinnedIpNetworkBackend() if inner_transport is None else None
        self._public_pool = (
            httpcore.AsyncConnectionPool(network_backend=self._backend)
            if inner_transport is None
            else None
        )
        self._private_pool = (
            httpcore.AsyncConnectionPool(network_backend=self._backend)
            if inner_transport is None
            else None
        )

    def _acquire_buffer(self, permit: ExecutionPermit, size: int) -> None:
        if size > permit.spec.max_response_bytes:
            raise KestDeniedError(
                DenialCode.RESPONSE_SIZE_EXCEEDED,
                permit.entry_id,
                permit.trace_id,
                f"response {size} bytes exceeds permit cap {permit.spec.max_response_bytes}",
            )
        max_total = int(getattr(self.runtime, "max_concurrent_response_buffer_bytes", 33_554_432))
        lock = getattr(self.runtime, "_buffer_lock", self._buffer_lock)
        with lock:
            current = int(getattr(self.runtime, "_buffered_bytes_in_flight", 0))
            if current + size > max_total:
                raise KestDeniedError(
                    DenialCode.RESPONSE_SIZE_EXCEEDED,
                    permit.entry_id,
                    permit.trace_id,
                    "runtime max_concurrent_response_buffer_bytes exceeded",
                )
            self.runtime._buffered_bytes_in_flight = current + size

    def _release_buffer(self, size: int) -> None:
        lock = getattr(self.runtime, "_buffer_lock", self._buffer_lock)
        with lock:
            current = int(getattr(self.runtime, "_buffered_bytes_in_flight", 0))
            self.runtime._buffered_bytes_in_flight = max(0, current - size)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        permit = get_active_permit()
        if permit is None or not permit.is_active_issued():
            entry_id = permit.entry_id if permit is not None else ""
            trace_id = permit.trace_id if permit is not None else ("0" * 32)
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                entry_id,
                trace_id,
                "active Issued ExecutionPermit required before outbound HTTP dispatch",
            )

        body_bytes_req = await request.aread()
        try:
            method, origin, path_query, body = _extract_request_parts(request, body_bytes_req)
            computed_sha = kest_kernel.compute_http_request_sha256(method, origin, path_query, body)
        except (ValueError, UnicodeError) as exc:
            permit.retire()
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                permit.entry_id,
                permit.trace_id,
                str(exc),
            ) from exc

        if not permit.spec.bound_request_sha256 or computed_sha != permit.spec.bound_request_sha256:
            permit.retire()
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                permit.entry_id,
                permit.trace_id,
                "request SHA-256 mismatch against bound ExecutionPermit",
            )

        url = urlsplit(str(request.url))
        raw_host = url.hostname or ""
        try:
            host = raw_host.encode("idna").decode("ascii").lower() if raw_host else ""
            port = url.port or (443 if url.scheme.lower() == "https" else 80)
            resolved_ips = await self._resolver(host, port)
        except Exception as exc:
            permit.retire()
            if isinstance(exc, KestDeniedError):
                raise
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                permit.entry_id,
                permit.trace_id,
                f"DNS resolution failed for target host '{raw_host}': {exc}",
            ) from exc
        if not resolved_ips or any(
            not is_ip_allowed(ip, allow_private_egress=permit.spec.allow_private_egress)
            for ip in resolved_ips
        ):
            permit.retire()
            raise KestDeniedError(
                DenialCode.EXECUTION_PERMIT_MISSING,
                permit.entry_id,
                permit.trace_id,
                f"SSRF check blocked target host '{host}'",
            )

        pinned_ip = resolved_ips[0]
        permit.transition_dispatching()
        reserved = 0
        chunks: list[bytes] = []

        async def _collect_bounded(byte_iter: Any, close_fn: Any) -> bytes:
            nonlocal reserved
            try:
                async for chunk in byte_iter:
                    if not chunk:
                        continue
                    if reserved + len(chunk) > permit.spec.max_response_bytes:
                        raise KestDeniedError(
                            DenialCode.RESPONSE_SIZE_EXCEEDED,
                            permit.entry_id,
                            permit.trace_id,
                            f"response exceeds permit cap {permit.spec.max_response_bytes}",
                        )
                    self._acquire_buffer(permit, len(chunk))
                    reserved += len(chunk)
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                await close_fn()

        try:
            with _pinned_target_scope(host, pinned_ip):
                if self._inner_transport is not None:
                    raw_resp = await self._inner_transport.handle_async_request(request)
                    body_bytes = await _collect_bounded(raw_resp.aiter_bytes(), raw_resp.aclose)
                    response = httpx.Response(
                        status_code=raw_resp.status_code,
                        headers=raw_resp.headers,
                        content=body_bytes,
                        request=request,
                    )
                else:
                    pool = (
                        self._private_pool
                        if permit.spec.allow_private_egress
                        else self._public_pool
                    )
                    if pool is None:
                        raise RuntimeError("KestAsyncTransport HTTP pool is not initialized")
                    req = httpcore.Request(
                        method=request.method.encode("ascii"),
                        url=httpcore.URL(
                            scheme=request.url.scheme.encode("ascii"),
                            host=request.url.raw_host,
                            port=request.url.port,
                            target=request.url.raw_path,
                        ),
                        headers=request.headers.raw,
                        content=request.content,
                    )
                    core_resp = await pool.handle_async_request(req)
                    body_bytes = await _collect_bounded(core_resp.aiter_stream(), core_resp.aclose)
                    response = httpx.Response(
                        status_code=core_resp.status,
                        headers=core_resp.headers,
                        content=body_bytes,
                        request=request,
                    )
        except BaseException:
            if reserved:
                self._release_buffer(reserved)
                reserved = 0
            raise
        finally:
            permit.retire()

        try:
            if permit.is_two_phase:
                await permit.inspect_response(body_bytes)
        finally:
            if reserved:
                self._release_buffer(reserved)
        return response

    async def aclose(self) -> None:
        if self._inner_transport is not None:
            await self._inner_transport.aclose()
        if self._public_pool is not None:
            await self._public_pool.aclose()
        if self._private_pool is not None:
            await self._private_pool.aclose()


def create_kest_async_client(
    runtime: Any,
    *,
    inner_transport: httpx.AsyncBaseTransport | None = None,
    resolver: AsyncHostResolver | None = None,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient bound to KestAsyncTransport with follow_redirects=False."""
    kwargs.pop("transport", None)
    kwargs["follow_redirects"] = False
    transport = KestAsyncTransport(runtime, inner_transport=inner_transport, resolver=resolver)
    return httpx.AsyncClient(transport=transport, **kwargs)
