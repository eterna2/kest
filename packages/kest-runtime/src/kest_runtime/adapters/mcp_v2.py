from __future__ import annotations

import copy
import functools
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import kest_kernel
from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError


def strip_kest_meta(params: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of MCP params with Kest-Lineage / Kest-PoP stripped from _meta."""
    clean = copy.deepcopy(params)
    meta = clean.get("_meta")
    if isinstance(meta, dict):
        meta.pop("Kest-Lineage", None)
        meta.pop("Kest-PoP", None)
        if not meta:
            clean.pop("_meta", None)
    return clean


def verify_mcp_http_request(
    *,
    headers: Mapping[str, str],
    body_bytes: bytes,
) -> tuple[str, str, dict[str, Any], dict[str, str]]:
    """Validate MCP v2 Streamable HTTP headers vs JSON-RPC body and strip Kest _meta."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    mcp_method = lower_headers.get("mcp-method")
    mcp_name = lower_headers.get("mcp-name")

    try:
        parsed = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise KestDeniedError(
            DenialCode.MCP_HEADER_BODY_MISMATCH, "", "0" * 32, f"invalid JSON-RPC body: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise KestDeniedError(
            DenialCode.MCP_HEADER_BODY_MISMATCH,
            "",
            "0" * 32,
            "JSON-RPC batch arrays and non-object requests are rejected",
        )

    method = parsed.get("method")
    if not isinstance(method, str) or not mcp_method or mcp_method != method:
        raise KestDeniedError(
            DenialCode.MCP_HEADER_BODY_MISMATCH,
            "",
            "0" * 32,
            "Mcp-Method header missing or does not match JSON-RPC method",
        )

    raw_params = parsed.get("params")
    params: dict[str, Any] = dict(raw_params) if isinstance(raw_params, dict) else {}
    raw_meta = params.get("_meta")
    kest_headers: dict[str, str] = {}
    for hdr_key in ("kest-lineage", "kest-pop"):
        if hdr_key in lower_headers:
            kest_headers[hdr_key] = lower_headers[hdr_key]
    if isinstance(raw_meta, dict):
        if "Kest-Lineage" in raw_meta and "kest-lineage" not in kest_headers:
            kest_headers["kest-lineage"] = str(raw_meta["Kest-Lineage"])
        if "Kest-PoP" in raw_meta and "kest-pop" not in kest_headers:
            kest_headers["kest-pop"] = str(raw_meta["Kest-PoP"])

    clean_params = strip_kest_meta(params)
    if method == "tools/call":
        body_name = clean_params.get("name")
        if not isinstance(body_name, str) or not mcp_name or mcp_name != body_name:
            raise KestDeniedError(
                DenialCode.MCP_HEADER_BODY_MISMATCH,
                "",
                "0" * 32,
                "Mcp-Name header missing or does not match JSON-RPC params.name",
            )
        target = body_name
        call_args = clean_params.get("arguments")
        hash_params = call_args if isinstance(call_args, dict) else {}
    else:
        target = str(clean_params.get("uri") or clean_params.get("name") or "")
        hash_params = clean_params

    return method, target, hash_params, kest_headers


class KestMcpClient:
    """MCP v2 client helper attaching paired Kest-Lineage, Kest-PoP, and Mcp-* headers."""

    def __init__(self, runtime: Any, *, target_aud: str) -> None:
        self.runtime = runtime
        self.target_aud = target_aud

    async def prepare_call_headers(
        self,
        session: Any,
        *,
        child_scope_id: str,
        subject_agent_id: str | None,
        method: str,
        target: str,
        params: dict[str, Any],
    ) -> dict[str, str]:
        clean = strip_kest_meta(params)
        req_sha = kest_kernel.compute_mcp_request_sha256(method, target, json.dumps(clean))
        lineage_jws = await self.runtime.handoff_out(
            session, child_scope_id=child_scope_id, subject_agent_id=subject_agent_id
        )
        pop_jws = await self.runtime.identity_verifier.sign_pop(
            self.runtime.agent_id,
            self.target_aud,
            session.pinned_manifest_digest or self.runtime.ring.current.manifest_digest,
            req_sha,
            self.runtime.clock(),
        )
        headers = {
            "Kest-Lineage": lineage_jws,
            "Kest-PoP": pop_jws,
            "Mcp-Method": method,
        }
        if method == "tools/call":
            headers["Mcp-Name"] = target
        return headers


def _extract_kest_meta_tokens(
    arguments: Mapping[str, Any] | None,
    context: Any,
) -> tuple[str | None, str | None]:
    lineage_jws: str | None = None
    pop_jws: str | None = None

    def _pull(meta: Any) -> None:
        nonlocal lineage_jws, pop_jws
        if isinstance(meta, Mapping):
            if lineage_jws is None and meta.get("Kest-Lineage") is not None:
                lineage_jws = str(meta["Kest-Lineage"])
            if pop_jws is None and meta.get("Kest-PoP") is not None:
                pop_jws = str(meta["Kest-PoP"])
        elif meta is not None:
            extra = getattr(meta, "model_extra", None)
            if isinstance(extra, Mapping):
                _pull(extra)

    if isinstance(arguments, Mapping):
        _pull(arguments.get("_meta"))
    req_ctx = getattr(context, "request_context", None)
    if req_ctx is not None:
        _pull(getattr(req_ctx, "meta", None))
    for attr in ("input_params", "_input_params"):
        inp = getattr(context, attr, None)
        if inp is not None:
            _pull(getattr(inp, "meta", None))
            _pull(getattr(inp, "_meta", None))
            inp_args = getattr(inp, "arguments", None)
            if isinstance(inp_args, Mapping):
                _pull(inp_args.get("_meta"))
    return lineage_jws, pop_jws


def _serialize_mcp_result(result: Any) -> bytes:
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if (
            isinstance(structured, dict)
            and list(structured.keys()) == ["result"]
            and isinstance(structured["result"], str)
        ):
            return structured["result"].encode("utf-8")
        return json.dumps(structured, default=str).encode("utf-8")

    content_blocks = getattr(result, "content", None)
    if isinstance(content_blocks, list):
        texts: list[str] = [
            t for b in content_blocks if isinstance(t := getattr(b, "text", None), str)
        ]
        if len(texts) == 1 and len(content_blocks) == 1:
            return texts[0].encode("utf-8")
        if texts:
            return json.dumps(texts, default=str).encode("utf-8")

    if isinstance(result, (list, tuple)) and result and all(hasattr(x, "content") for x in result):
        unwrapped = [x.content for x in result]
        if len(unwrapped) == 1:
            only = unwrapped[0]
            if isinstance(only, bytes):
                return only
            if isinstance(only, str):
                return only.encode("utf-8")
        return json.dumps(unwrapped, default=str).encode("utf-8")

    if hasattr(result, "model_dump"):
        return json.dumps(result.model_dump(mode="json"), default=str).encode("utf-8")
    if isinstance(result, (list, tuple)):
        items = [
            item.model_dump(mode="json") if hasattr(item, "model_dump") else item for item in result
        ]
        return json.dumps(items, default=str).encode("utf-8")
    if isinstance(result, bytes):
        return result
    if isinstance(result, str):
        return result.encode("utf-8")
    return json.dumps(result, default=str).encode("utf-8")


async def _resolve_mcp_session(
    *,
    runtime: Any,
    session_getter: Callable[[], Any] | None,
    arguments: Mapping[str, Any] | None,
    context: Any,
    req_sha: str,
) -> Any:
    lineage_jws, pop_jws = _extract_kest_meta_tokens(arguments, context)
    if (lineage_jws is None) != (pop_jws is None):
        raise KestDeniedError(
            DenialCode.MANIFEST_POP_FAILED,
            "",
            "0" * 32,
            "paired Kest-Lineage and Kest-PoP tokens required",
        )
    if lineage_jws is not None and pop_jws is not None:
        return await runtime.handoff_in(
            target_aud=runtime.agent_id,
            request_sha256=req_sha,
            lineage_jws=lineage_jws,
            pop_jws=pop_jws,
        )
    if session_getter is not None:
        session = session_getter()
        if session is not None:
            return session
    from kest_runtime.adapters.fastapi import get_current_session

    current = get_current_session()
    if current is not None:
        return current
    raise KestDeniedError(
        DenialCode.EXECUTION_PERMIT_MISSING,
        "",
        "0" * 32,
        "missing active KestSession or paired Kest-Lineage/Kest-PoP metadata",
    )


def wrap_fastmcp_server(
    server: Any,
    runtime: Any,
    *,
    session_getter: Callable[[], Any] | None = None,
) -> Any:
    """Wrap an MCPServer (`mcp>=2.0`) or FastMCP-compatible router dispatcher fail-closed."""
    orig_call_tool: Callable[..., Awaitable[Any]] = server.call_tool

    @functools.wraps(orig_call_tool)
    async def guarded_call_tool(
        name: str,
        arguments: dict[str, Any] | None = None,
        context: Any = None,
    ) -> Any:
        raw_args = arguments or {}
        clean_args = strip_kest_meta(raw_args)
        try:
            req_sha = kest_kernel.compute_mcp_request_sha256(
                "tools/call", name, json.dumps(clean_args)
            )
            session = await _resolve_mcp_session(
                runtime=runtime,
                session_getter=session_getter,
                arguments=raw_args,
                context=context,
                req_sha=req_sha,
            )
            async with runtime.guard(
                session,
                name,
                clean_args,
                target_aud=runtime.agent_id,
                normalized_request_sha256=req_sha,
            ) as permit:
                res = await orig_call_tool(name, clean_args, context)
                if permit.is_two_phase:
                    await permit.inspect_response(_serialize_mcp_result(res))
                return res
        except KestDeniedError as exc:
            try:
                from mcp.types import CallToolResult, TextContent

                return CallToolResult(
                    content=[TextContent(type="text", text=exc.llm_message)],
                    is_error=True,
                )
            except ImportError:
                raise RuntimeError(exc.llm_message) from None

    server.call_tool = guarded_call_tool

    orig_read_resource: Callable[..., Awaitable[Any]] | None = getattr(
        server, "read_resource", None
    )
    if orig_read_resource is not None:

        @functools.wraps(orig_read_resource)
        async def guarded_read_resource(uri: Any, context: Any = None) -> Any:
            uri_str = str(uri)
            try:
                req_sha = kest_kernel.compute_mcp_request_sha256(
                    "resources/read", uri_str, json.dumps({"uri": uri_str})
                )
                session = await _resolve_mcp_session(
                    runtime=runtime,
                    session_getter=session_getter,
                    arguments=None,
                    context=context,
                    req_sha=req_sha,
                )
                async with runtime.guard(
                    session,
                    uri_str,
                    {"uri": uri_str},
                    target_aud=runtime.agent_id,
                    normalized_request_sha256=req_sha,
                ) as permit:
                    res = await orig_read_resource(uri, context)
                    if permit.is_two_phase:
                        await permit.inspect_response(_serialize_mcp_result(res))
                    return res
            except KestDeniedError as exc:
                try:
                    from mcp.server.mcpserver.exceptions import ResourceError

                    raise ResourceError(exc.llm_message) from None
                except ImportError:
                    raise RuntimeError(exc.llm_message) from None

        server.read_resource = guarded_read_resource

    return server
