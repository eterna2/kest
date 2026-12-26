from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError

CANONICAL_MCP_DENIAL_RESULT_JSON = (
    '{"content":[{"text":"CAPABILITY_UNAVAILABLE","type":"text"}],"isError":true}'
)


def _dump_block(block: Any) -> Any:
    if isinstance(block, Mapping):
        return dict(block)
    if hasattr(block, "model_dump"):
        dumped = block.model_dump(mode="json", by_alias=True, exclude_none=True)
        extra = getattr(block, "model_extra", None)
        if isinstance(extra, Mapping):
            for k, v in extra.items():
                if v is not None and k not in dumped:
                    dumped[k] = v
        return dumped
    if isinstance(block, str):
        return {"type": "text", "text": block}
    raise KestDeniedError(
        DenialCode.NON_CANONICAL_PAYLOAD,
        "",
        "0" * 32,
        f"unsupported MCP content block type: {type(block).__name__}",
    )


def _extract_meta_dict(result: Any) -> dict[str, Any]:
    raw_meta: Any = None
    if isinstance(result, Mapping):
        raw_meta = result.get("_meta")
        if raw_meta is None:
            raw_meta = result.get("meta")
    else:
        raw_meta = getattr(result, "meta", None)
        if raw_meta is None:
            raw_meta = getattr(result, "_meta", None)
    if raw_meta is None:
        return {}
    if isinstance(raw_meta, Mapping):
        return dict(raw_meta)
    if hasattr(raw_meta, "model_dump"):
        dumped = raw_meta.model_dump(mode="json", by_alias=True, exclude_none=True)
        extra = getattr(raw_meta, "model_extra", None)
        if isinstance(extra, Mapping):
            for k, v in extra.items():
                if v is not None and k not in dumped:
                    dumped[k] = v
        return dict(dumped)
    return {}


def extract_mcp_receipt(result: Any) -> str | None:
    """Extract _meta['Kest-Receipt'] from a CallToolResult or mapping."""
    meta = _extract_meta_dict(result)
    val = meta.get("Kest-Receipt")
    return str(val) if isinstance(val, str) else None


def normalize_mcp_result(result: Any) -> Any:
    """Normalize handler returns into an MCP CallToolResult (or dict fallback)."""
    if result is None:
        raise KestDeniedError(
            DenialCode.NON_CANONICAL_PAYLOAD,
            "",
            "0" * 32,
            "MCP tool handler returned None",
        )
    try:
        from mcp.types import CallToolResult, TextContent
    except ImportError:
        CallToolResult = None  # type: ignore[assignment,misc]
        TextContent = None  # type: ignore[assignment,misc]

    # Already a CallToolResult
    if CallToolResult is not None and isinstance(result, CallToolResult):
        cleaned_meta = _extract_meta_dict(result)
        cleaned_meta.pop("Kest-Receipt", None)
        return result.model_copy(update={"meta": cleaned_meta or None})

    # FastMCP tuple form: (content_blocks, structured_content)
    if (
        isinstance(result, tuple)
        and len(result) == 2
        and isinstance(result[0], (list, tuple))
        and isinstance(result[1], dict)
    ):
        blocks, structured = result
        if CallToolResult is not None:
            return CallToolResult(
                content=list(blocks),
                structured_content=structured,
                is_error=False,
            )
        return {
            "content": [_dump_block(b) for b in blocks],
            "structuredContent": structured,
            "isError": False,
        }

    # Mapping that already resembles CallToolResult
    if isinstance(result, Mapping) and "content" in result and "isError" in result:
        cleaned_meta = _extract_meta_dict(result)
        cleaned_meta.pop("Kest-Receipt", None)
        out = dict(result)
        if cleaned_meta:
            out["_meta"] = cleaned_meta
        else:
            out.pop("_meta", None)
        return out

    # List of content blocks
    if isinstance(result, list):
        if CallToolResult is not None:
            return CallToolResult(content=result, is_error=False)
        return {"content": [_dump_block(b) for b in result], "isError": False}

    # Dict / str / bytes fallback wrapped as TextContent
    if isinstance(result, (bytes, bytearray)):
        text_val = bytes(result).decode("utf-8", errors="replace")
        if CallToolResult is not None and TextContent is not None:
            return CallToolResult(
                content=[TextContent(type="text", text=text_val)],
                is_error=False,
            )
        return {"content": [{"type": "text", "text": text_val}], "isError": False}

    if isinstance(result, str):
        if CallToolResult is not None and TextContent is not None:
            return CallToolResult(
                content=[TextContent(type="text", text=result)],
                is_error=False,
            )
        return {"content": [{"type": "text", "text": result}], "isError": False}

    if isinstance(result, Mapping):
        text_val = json.dumps(dict(result))
        if CallToolResult is not None and TextContent is not None:
            return CallToolResult(
                content=[TextContent(type="text", text=text_val)],
                structured_content=dict(result),
                is_error=False,
            )
        return {
            "content": [{"type": "text", "text": text_val}],
            "structuredContent": dict(result),
            "isError": False,
        }

    # Duck-typed CallToolResult (e.g. test doubles with content + is_error/isError)
    if hasattr(result, "content") and (hasattr(result, "is_error") or hasattr(result, "isError")):
        return result

    text_val = json.dumps(result, default=str)
    if CallToolResult is not None and TextContent is not None:
        return CallToolResult(
            content=[TextContent(type="text", text=text_val)],
            is_error=False,
        )
    return {"content": [{"type": "text", "text": text_val}], "isError": False}


def serialize_mcp_result_envelope(result: Any) -> tuple[str, dict[str, Any]]:
    """Build the canonical camelCase MCP CallToolResult envelope JSON (without Kest-Receipt)."""
    if isinstance(result, Mapping):
        if "content" in result and "isError" in result:
            raw_content = result["content"]
            is_error = bool(result["isError"])
            structured = result.get("structuredContent")
        elif "content" in result and "is_error" in result:
            raw_content = result["content"]
            is_error = bool(result["is_error"])
            structured = result.get("structured_content")
        else:
            raw_content = [{"type": "text", "text": json.dumps(dict(result))}]
            is_error = False
            structured = dict(result)
    elif hasattr(result, "content") and (hasattr(result, "is_error") or hasattr(result, "isError")):
        raw_content = getattr(result, "content", [])
        is_error = bool(result.is_error if hasattr(result, "is_error") else result.isError)
        structured = getattr(result, "structured_content", None)
        if structured is None:
            structured = getattr(result, "structuredContent", None)
    else:
        normalized = normalize_mcp_result(result)
        return serialize_mcp_result_envelope(normalized)

    if not isinstance(raw_content, (list, tuple)):
        raise KestDeniedError(
            DenialCode.NON_CANONICAL_PAYLOAD,
            "",
            "0" * 32,
            "MCP CallToolResult content must be a list",
        )

    envelope: dict[str, Any] = {
        "content": [_dump_block(b) for b in raw_content],
        "isError": is_error,
    }
    if structured is not None:
        envelope["structuredContent"] = structured

    meta = _extract_meta_dict(result)
    meta.pop("Kest-Receipt", None)
    if meta:
        envelope["_meta"] = meta

    return json.dumps(envelope), envelope


def attach_mcp_receipt(result: Any, receipt_jws: str | None) -> Any:
    """Attach (or strip when None) _meta['Kest-Receipt'] while preserving other _meta keys."""
    meta = _extract_meta_dict(result)
    meta.pop("Kest-Receipt", None)
    if receipt_jws is not None:
        meta["Kest-Receipt"] = receipt_jws

    try:
        from mcp.types import CallToolResult
    except ImportError:
        CallToolResult = None  # type: ignore[assignment,misc]

    if CallToolResult is not None and isinstance(result, CallToolResult):
        return result.model_copy(update={"meta": meta or None})
    if isinstance(result, Mapping):
        out = dict(result)
        if meta:
            out["_meta"] = meta
        else:
            out.pop("_meta", None)
        return out
    if hasattr(result, "model_copy"):
        return result.model_copy(update={"meta": meta or None})
    return result


def build_denial_call_tool_result(
    message: str = "CAPABILITY_UNAVAILABLE",
    *,
    receipt_jws: str | None = None,
) -> Any:
    meta = {"Kest-Receipt": receipt_jws} if receipt_jws is not None else None
    try:
        from mcp.types import CallToolResult, TextContent

        return CallToolResult(
            content=[TextContent(type="text", text=message)],
            is_error=True,
            _meta=meta,
        )
    except ImportError:
        out: dict[str, Any] = {
            "content": [{"type": "text", "text": message}],
            "isError": True,
        }
        if meta is not None:
            out["_meta"] = meta
        return out
