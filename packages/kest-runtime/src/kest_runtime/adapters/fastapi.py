from __future__ import annotations

import json
from collections.abc import Callable
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlsplit

import kest_kernel
from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError
from kest_runtime.session import KestSession

_CURRENT_SESSION: ContextVar[KestSession | None] = ContextVar("_CURRENT_SESSION", default=None)


def get_current_session() -> KestSession | None:
    return _CURRENT_SESSION.get()


class KestMiddleware:
    """Eager-initialized ASGI / FastAPI middleware binding session context and translating denials."""

    def __init__(
        self,
        app: Any,
        *,
        runtime: Any,
        header_prefix: str = "Kest-",
        session_resolver: Callable[[dict[str, Any]], KestSession] | None = None,
    ) -> None:
        self.app = app
        self.runtime = runtime
        self.header_prefix = header_prefix
        self.session_resolver = session_resolver

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers_map = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", ())
        }
        prefix = self.header_prefix.lower()
        lineage_jws = headers_map.get(f"{prefix}lineage")
        pop_jws = headers_map.get(f"{prefix}pop")

        session: KestSession | None = None
        response_started = False

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        app_receive = receive
        try:
            if (lineage_jws is None) != (pop_jws is None):
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    "",
                    "0" * 32,
                    "paired Kest-Lineage and Kest-PoP headers required",
                )
            if lineage_jws is not None and pop_jws is not None:
                body_chunks: list[bytes] = []
                while True:
                    msg = await receive()
                    if msg.get("type") != "http.request":
                        break
                    body_chunks.append(bytes(msg.get("body", b"")))
                    if not msg.get("more_body", False):
                        break
                req_body = b"".join(body_chunks)
                replayed = False

                async def _replay_receive() -> dict[str, Any]:
                    nonlocal replayed
                    if not replayed:
                        replayed = True
                        return {"type": "http.request", "body": req_body, "more_body": False}
                    return await receive()  # type: ignore[no-any-return]

                app_receive = _replay_receive

                try:
                    scheme = str(scope.get("scheme", "http")).lower()
                    host_header = headers_map.get("host", "").strip() or "localhost"
                    parsed = urlsplit(f"{scheme}://{host_header}")
                    if (
                        parsed.hostname is None
                        or parsed.username is not None
                        or parsed.password is not None
                        or parsed.path
                        or parsed.query
                        or parsed.fragment
                    ):
                        raise ValueError("invalid Host header")
                    norm_host = parsed.hostname.encode("idna").decode("ascii").lower()
                    host_part = f"[{norm_host}]" if ":" in norm_host else norm_host
                    port = parsed.port
                    if (
                        port is None
                        or (scheme == "http" and port == 80)
                        or (scheme == "https" and port == 443)
                    ):
                        origin = f"{scheme}://{host_part}"
                    else:
                        origin = f"{scheme}://{host_part}:{port}"

                    raw_path = str(scope.get("path", "/")) or "/"
                    raw_qs = scope.get("query_string", b"")
                    qs_str = (
                        raw_qs.decode("latin-1")
                        if isinstance(raw_qs, (bytes, bytearray))
                        else str(raw_qs)
                    )
                    path_query = f"{raw_path}?{qs_str}" if qs_str else raw_path
                    req_sha = kest_kernel.compute_http_request_sha256(
                        str(scope.get("method", "GET")).upper(),
                        origin,
                        path_query,
                        req_body,
                    )
                except ValueError as exc:
                    raise KestDeniedError(
                        DenialCode.MANIFEST_POP_FAILED,
                        "",
                        "0" * 32,
                        str(exc),
                    ) from exc

                session = await self.runtime.handoff_in(
                    target_aud=self.runtime.agent_id,
                    request_sha256=req_sha,
                    lineage_jws=lineage_jws,
                    pop_jws=pop_jws,
                )
            elif self.session_resolver is not None:
                session = self.session_resolver(scope)
            else:
                session = self.runtime.new_session()

            tok = _CURRENT_SESSION.set(session)
            try:
                await self.app(scope, app_receive, _send_wrapper)
            finally:
                _CURRENT_SESSION.reset(tok)
        except KestDeniedError as exc:
            if response_started:
                raise
            body = json.dumps(
                {
                    "error": exc.llm_message,
                    "denial_code": exc.code.value,
                    "entry_id": exc.entry_id,
                    "trace_id": exc.trace_id,
                }
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
