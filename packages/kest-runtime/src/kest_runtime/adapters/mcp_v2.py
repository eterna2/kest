from __future__ import annotations

import copy
import functools
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import kest_kernel
from kest_kernel import DenialCode

from kest_runtime._mcp_wire import (
    attach_mcp_receipt,
    build_denial_call_tool_result,
    extract_mcp_receipt,
    normalize_mcp_result,
    serialize_mcp_result_envelope,
)
from kest_runtime.errors import KestDeniedError
from kest_runtime.otel import KestTelemetry
from kest_runtime.stores._engine import _extract_unverified_jws_payload


def strip_kest_meta(params: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of MCP params with Kest-{Lineage,PoP,Approval,Receipt} stripped from _meta."""
    clean = copy.deepcopy(params)
    meta = clean.get("_meta")
    if isinstance(meta, dict):
        meta.pop("Kest-Lineage", None)
        meta.pop("Kest-PoP", None)
        meta.pop("Kest-Approval", None)
        meta.pop("Kest-Receipt", None)
        if not meta:
            clean.pop("_meta", None)
    return clean


def _merge_token_channel(
    hdr_val: str | None,
    meta_val: str | None,
    name: str,
    telemetry: KestTelemetry | None = None,
) -> str | None:
    if hdr_val is not None and meta_val is not None and hdr_val != meta_val:
        if telemetry is not None:
            telemetry.record_mcp_header_meta_mismatch()
        raise KestDeniedError(
            DenialCode.MCP_HEADER_BODY_MISMATCH,
            "",
            "0" * 32,
            f"HTTP header and _meta disagree on {name}",
        )
    return hdr_val if hdr_val is not None else meta_val


def verify_mcp_http_request(
    *,
    headers: Mapping[str, str],
    body_bytes: bytes,
    telemetry: KestTelemetry | None = None,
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
    for hdr_key, meta_key in (
        ("kest-lineage", "Kest-Lineage"),
        ("kest-pop", "Kest-PoP"),
        ("kest-approval", "Kest-Approval"),
    ):
        h_val = lower_headers.get(hdr_key)
        m_val = (
            str(raw_meta[meta_key])
            if isinstance(raw_meta, dict) and raw_meta.get(meta_key) is not None
            else None
        )
        merged = _merge_token_channel(h_val, m_val, meta_key, telemetry)
        if merged is not None:
            kest_headers[hdr_key] = merged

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
    """MCP v2 client helper attaching paired Kest-Lineage, Kest-PoP, and optional Kest-Approval."""

    def __init__(self, runtime: Any, *, target_aud: str | None = None) -> None:
        self.runtime = runtime
        self.target_aud = target_aud

    def _resolve_target_aud(self, target: str, permit: Any | None) -> str:
        spec_remote = self.runtime.ring.current_meta.tool_remote_aud.get(target)
        permit_remote = getattr(permit, "remote_aud", None) if permit is not None else None
        authoritative = permit_remote or (
            spec_remote
            if spec_remote is not None and spec_remote != self.runtime.agent_id
            else None
        )
        if authoritative is not None:
            if self.target_aud is not None and self.target_aud != authoritative:
                raise KestDeniedError(
                    DenialCode.APPROVAL_ARGS_MISMATCH,
                    "",
                    "0" * 32,
                    "KestMcpClient target_aud disagrees with ToolSpec.remote_aud",
                )
            return str(authoritative)
        if self.target_aud is not None and self.target_aud not in (
            "local",
            self.runtime.agent_id,
        ):
            raise KestDeniedError(
                DenialCode.APPROVAL_ARGS_MISMATCH,
                "",
                "0" * 32,
                "KestMcpClient target_aud disagrees with local tool hosting",
            )
        return self.target_aud or "local"

    async def _build_tokens(
        self,
        session: Any,
        *,
        method: str,
        target: str,
        params: dict[str, Any],
        permit: Any | None = None,
        approval_jws: str | None = None,
        child_scope_id: str | None = None,
        subject_agent_id: str | None = None,
    ) -> dict[str, str]:
        clean = strip_kest_meta(params)
        req_sha = kest_kernel.compute_mcp_request_sha256(method, target, json.dumps(clean))
        eff_aud = self._resolve_target_aud(target, permit)
        lineage_jws = (
            permit.outbound_lineage_jws
            if permit is not None and getattr(permit, "outbound_lineage_jws", None) is not None
            else await self.runtime.handoff_out(
                session,
                child_scope_id=child_scope_id or session.scope_id,
                subject_agent_id=subject_agent_id or eff_aud,
            )
        )
        pop_jws = await self.runtime.identity_verifier.sign_pop(
            self.runtime.agent_id,
            eff_aud,
            session.pinned_manifest_digest or self.runtime.ring.current.manifest_digest,
            req_sha,
            self.runtime.clock(),
        )
        if permit is not None and hasattr(permit, "bind_mcp_call"):
            pop_claims = _extract_unverified_jws_payload(pop_jws) or {}
            pop_jti = str(pop_claims.get("jti", ""))
            permit.bind_mcp_call(pop_jti, req_sha)
        tokens: dict[str, str] = {
            "Kest-Lineage": lineage_jws,
            "Kest-PoP": pop_jws,
        }
        if approval_jws is not None:
            tokens["Kest-Approval"] = approval_jws
        return tokens

    async def prepare_call_headers(
        self,
        session: Any,
        *,
        method: str,
        target: str,
        params: dict[str, Any],
        permit: Any | None = None,
        approval_jws: str | None = None,
        child_scope_id: str | None = None,
        subject_agent_id: str | None = None,
    ) -> dict[str, str]:
        tokens = await self._build_tokens(
            session,
            method=method,
            target=target,
            params=params,
            permit=permit,
            approval_jws=approval_jws,
            child_scope_id=child_scope_id,
            subject_agent_id=subject_agent_id,
        )
        tokens["Mcp-Method"] = method
        if method == "tools/call":
            tokens["Mcp-Name"] = target
        return tokens

    async def prepare_call_meta(
        self,
        session: Any,
        *,
        method: str,
        target: str,
        params: dict[str, Any],
        permit: Any | None = None,
        approval_jws: str | None = None,
        child_scope_id: str | None = None,
        subject_agent_id: str | None = None,
    ) -> dict[str, str]:
        return await self._build_tokens(
            session,
            method=method,
            target=target,
            params=params,
            permit=permit,
            approval_jws=approval_jws,
            child_scope_id=child_scope_id,
            subject_agent_id=subject_agent_id,
        )

    async def verify_tool_result(self, permit: Any, result: Any) -> Any:
        normalized = normalize_mcp_result(result)
        envelope_json, _ = serialize_mcp_result_envelope(normalized)
        receipt_jws = extract_mcp_receipt(result)
        await permit.inspect_response(envelope_json.encode("utf-8"), receipt_jws=receipt_jws)
        return attach_mcp_receipt(normalized, receipt_jws)

    async def call_tool(
        self,
        session: Any,
        invoke: Callable[..., Awaitable[Any]],
        *,
        name: str,
        arguments: dict[str, Any],
        transport: str = "http",
        permit: Any | None = None,
        approval_jws: str | None = None,
    ) -> Any:
        clean_args = strip_kest_meta(arguments)
        if transport == "stdio":
            meta = await self.prepare_call_meta(
                session,
                method="tools/call",
                target=name,
                params=clean_args,
                permit=permit,
                approval_jws=approval_jws,
            )
            call_kwargs: dict[str, Any] = {"meta": meta}
        else:
            headers = await self.prepare_call_headers(
                session,
                method="tools/call",
                target=name,
                params=clean_args,
                permit=permit,
                approval_jws=approval_jws,
            )
            call_kwargs = {"headers": headers}

        try:
            raw_res = await invoke(name, clean_args, **call_kwargs)
        except KestDeniedError:
            raise
        except Exception as orig_exc:
            if permit is not None and not permit.response_outcome_committed:
                try:
                    await permit.inspect_response(b"", receipt_jws=None)
                except KestDeniedError as denial_exc:
                    # RECEIPT_MISSING denial is committed; re-raise original dispatch error
                    # with the denial chained as __cause__ (fail-closed, no swallowed error).
                    raise orig_exc from denial_exc
            raise

        if permit is not None:
            return await self.verify_tool_result(permit, raw_res)
        return raw_res


def _extract_kest_tokens(
    arguments: Mapping[str, Any] | None,
    context: Any,
    *,
    method: str = "tools/call",
    target: str = "",
    telemetry: KestTelemetry | None = None,
) -> tuple[str | None, str | None, str | None]:
    meta_tokens: dict[str, str] = {}
    hdr_tokens: dict[str, str] = {}

    def _pull_meta(meta: Any) -> None:
        if isinstance(meta, Mapping):
            for key in ("Kest-Lineage", "Kest-PoP", "Kest-Approval"):
                if key not in meta_tokens and meta.get(key) is not None:
                    meta_tokens[key] = str(meta[key])
        elif meta is not None:
            extra = getattr(meta, "model_extra", None)
            if isinstance(extra, Mapping):
                _pull_meta(extra)

    if isinstance(arguments, Mapping):
        _pull_meta(arguments.get("_meta"))
    req_ctx = getattr(context, "request_context", None)
    if req_ctx is not None:
        _pull_meta(getattr(req_ctx, "meta", None))
        req_obj = getattr(req_ctx, "request", None)
        req_headers = getattr(req_obj, "headers", None) if req_obj is not None else None
        if isinstance(req_headers, Mapping):
            lower_hdrs = {str(k).lower(): str(v) for k, v in req_headers.items()}
            mcp_method = lower_hdrs.get("mcp-method")
            if mcp_method is not None and mcp_method != method:
                raise KestDeniedError(
                    DenialCode.MCP_HEADER_BODY_MISMATCH,
                    "",
                    "0" * 32,
                    "Mcp-Method header does not match JSON-RPC method",
                )
            mcp_name = lower_hdrs.get("mcp-name")
            if method == "tools/call" and mcp_name is not None and mcp_name != target:
                raise KestDeniedError(
                    DenialCode.MCP_HEADER_BODY_MISMATCH,
                    "",
                    "0" * 32,
                    "Mcp-Name header does not match JSON-RPC params.name",
                )
            for lkey, ckey in (
                ("kest-lineage", "Kest-Lineage"),
                ("kest-pop", "Kest-PoP"),
                ("kest-approval", "Kest-Approval"),
            ):
                if lkey in lower_hdrs:
                    hdr_tokens[ckey] = lower_hdrs[lkey]

    for attr in ("input_params", "_input_params"):
        inp = getattr(context, attr, None)
        if inp is not None:
            _pull_meta(getattr(inp, "meta", None))
            _pull_meta(getattr(inp, "_meta", None))
            inp_args = getattr(inp, "arguments", None)
            if isinstance(inp_args, Mapping):
                _pull_meta(inp_args.get("_meta"))

    lineage_jws = _merge_token_channel(
        hdr_tokens.get("Kest-Lineage"), meta_tokens.get("Kest-Lineage"), "Kest-Lineage", telemetry
    )
    pop_jws = _merge_token_channel(
        hdr_tokens.get("Kest-PoP"), meta_tokens.get("Kest-PoP"), "Kest-PoP", telemetry
    )
    approval_jws = _merge_token_channel(
        hdr_tokens.get("Kest-Approval"),
        meta_tokens.get("Kest-Approval"),
        "Kest-Approval",
        telemetry,
    )
    return lineage_jws, pop_jws, approval_jws


async def _resolve_local_mcp_session(
    *,
    runtime: Any,
    session_getter: Callable[[], Any] | None,
) -> Any:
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
    runtime_or_verifier: Any,
    *,
    session_getter: Callable[[], Any] | None = None,
    telemetry: KestTelemetry | None = None,
) -> Any:
    """Wrap an MCPServer (`mcp>=2.0`) or FastMCP-compatible router fail-closed."""
    from kest_runtime.mcp_verifier import StatelessMcpVerifier

    is_stateless = isinstance(runtime_or_verifier, StatelessMcpVerifier)
    tel = telemetry or getattr(runtime_or_verifier, "telemetry", None)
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
            lineage_jws, pop_jws, approval_jws = _extract_kest_tokens(
                raw_args, context, method="tools/call", target=name, telemetry=tel
            )
            if (lineage_jws is None) != (pop_jws is None):
                raise KestDeniedError(
                    DenialCode.MANIFEST_POP_FAILED,
                    "",
                    "0" * 32,
                    "paired Kest-Lineage and Kest-PoP tokens required",
                )

            if is_stateless:
                if lineage_jws is None or pop_jws is None:
                    raise KestDeniedError(
                        DenialCode.MANIFEST_POP_FAILED,
                        "",
                        "0" * 32,
                        "StatelessMcpVerifier requires paired Kest-Lineage and Kest-PoP tokens",
                    )
                return await runtime_or_verifier.verify_and_execute_mcp_call(
                    name,
                    clean_args,
                    lineage_jws=lineage_jws,
                    pop_jws=pop_jws,
                    approval_jws=approval_jws,
                    req_sha=req_sha,
                    invoke=lambda: orig_call_tool(name, clean_args, context),
                )

            # Durable KestRuntime: inbound paired tokens take coalesced 2-tx guard_mcp_call path.
            if lineage_jws is not None and pop_jws is not None:
                async with runtime_or_verifier.guard_mcp_call(
                    name,
                    clean_args,
                    lineage_jws=lineage_jws,
                    pop_jws=pop_jws,
                    approval_jws=approval_jws,
                    req_sha=req_sha,
                ) as mcp_ctx:
                    if mcp_ctx.permit is None:
                        return build_denial_call_tool_result(receipt_jws=mcp_ctx.signed_receipt)
                    raw_res = await orig_call_tool(name, clean_args, context)
                    normalized = normalize_mcp_result(raw_res)
                    envelope_json, _ = serialize_mcp_result_envelope(normalized)
                    try:
                        gate_res = await mcp_ctx.permit.inspect_response(
                            envelope_json.encode("utf-8")
                        )
                    except KestDeniedError:
                        return build_denial_call_tool_result(receipt_jws=mcp_ctx.signed_receipt)
                    return attach_mcp_receipt(normalized, gate_res.commit.signed_receipt)

            # Local single-hop session_getter path (no inbound tokens)
            session = await _resolve_local_mcp_session(
                runtime=runtime_or_verifier, session_getter=session_getter
            )
            async with runtime_or_verifier.guard(
                session,
                name,
                clean_args,
                target_aud=runtime_or_verifier.agent_id,
                normalized_request_sha256=req_sha,
                approval_jws=approval_jws,
                mcp_envelope=True,
            ) as permit:
                raw_res = await orig_call_tool(name, clean_args, context)
                normalized = normalize_mcp_result(raw_res)
                envelope_json, _ = serialize_mcp_result_envelope(normalized)
                await permit.inspect_response(envelope_json.encode("utf-8"))
                return normalized
        except KestDeniedError as exc:
            return build_denial_call_tool_result(exc.llm_message)

    server.call_tool = guarded_call_tool

    orig_read_resource: Callable[..., Awaitable[Any]] | None = getattr(
        server, "read_resource", None
    )
    if orig_read_resource is not None:

        @functools.wraps(orig_read_resource)
        async def guarded_read_resource(uri: Any, context: Any = None) -> Any:
            uri_str = str(uri)
            try:
                remote_aud = runtime_or_verifier.ring.current_meta.tool_remote_aud.get(uri_str)
                if remote_aud is not None and remote_aud != runtime_or_verifier.agent_id:
                    raise KestDeniedError(
                        DenialCode.RECEIPT_MISSING,
                        "",
                        "0" * 32,
                        "resources/read does not support remote_aud receipt verification",
                    )
                if is_stateless:
                    raise KestDeniedError(
                        DenialCode.STATELESS_STORE_REQUIRED,
                        "",
                        "0" * 32,
                        "resources/read is deferred on StatelessMcpVerifier",
                    )
                req_sha = kest_kernel.compute_mcp_request_sha256(
                    "resources/read", uri_str, json.dumps({"uri": uri_str})
                )
                lineage_jws, pop_jws, _approval_jws = _extract_kest_tokens(
                    None, context, method="resources/read", target=uri_str, telemetry=tel
                )
                if (lineage_jws is None) != (pop_jws is None):
                    raise KestDeniedError(
                        DenialCode.MANIFEST_POP_FAILED,
                        "",
                        "0" * 32,
                        "paired Kest-Lineage and Kest-PoP tokens required",
                    )
                if lineage_jws is not None and pop_jws is not None:
                    session = await runtime_or_verifier.handoff_in(
                        target_aud=runtime_or_verifier.agent_id,
                        request_sha256=req_sha,
                        lineage_jws=lineage_jws,
                        pop_jws=pop_jws,
                    )
                else:
                    session = await _resolve_local_mcp_session(
                        runtime=runtime_or_verifier, session_getter=session_getter
                    )
                async with runtime_or_verifier.guard(
                    session,
                    uri_str,
                    {"uri": uri_str},
                    target_aud=runtime_or_verifier.agent_id,
                    normalized_request_sha256=req_sha,
                ) as permit:
                    raw_res = await orig_read_resource(uri, context)
                    if permit.is_two_phase:
                        normalized = normalize_mcp_result(raw_res)
                        envelope_json, _ = serialize_mcp_result_envelope(normalized)
                        await permit.inspect_response(envelope_json.encode("utf-8"))
                    return raw_res
            except KestDeniedError as exc:
                try:
                    from mcp.server.mcpserver.exceptions import ResourceError

                    raise ResourceError(exc.llm_message) from None
                except ImportError:
                    raise RuntimeError(exc.llm_message) from None

        server.read_resource = guarded_read_resource

    return server


__all__ = [
    "KestMcpClient",
    "serialize_mcp_result_envelope",
    "strip_kest_meta",
    "verify_mcp_http_request",
    "wrap_fastmcp_server",
]
