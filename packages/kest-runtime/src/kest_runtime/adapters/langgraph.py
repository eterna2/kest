from __future__ import annotations

import asyncio
import contextvars
import json
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, TypedDict

from kest_kernel import DenialCode

from kest_runtime.errors import KestDeniedError


class LineageState(TypedDict, total=False):
    session_id: str
    scope_id: str
    coi_locks: dict[str, str]
    taints: list[str]
    state_version: int
    is_locked: bool


class Lineage:
    """Synchronous state reducer for parallel LangGraph Send() branches."""

    @staticmethod
    def merge(left: LineageState, right: LineageState) -> LineageState:
        merged_taints: list[str] = list(left.get("taints", []))
        seen_taints = set(merged_taints)
        for t in right.get("taints", []):
            if t not in seen_taints:
                seen_taints.add(t)
                merged_taints.append(t)

        merged_coi: dict[str, str] = dict(left.get("coi_locks", {}))
        locked = bool(left.get("is_locked", False) or right.get("is_locked", False))
        for grp, zone in right.get("coi_locks", {}).items():
            existing = merged_coi.get(grp)
            if existing is not None and existing != zone:
                locked = True
            else:
                merged_coi[grp] = zone

        return LineageState(
            session_id=right.get("session_id") or left.get("session_id", ""),
            scope_id=right.get("scope_id") or left.get("scope_id", "root"),
            coi_locks=merged_coi,
            taints=merged_taints,
            state_version=max(
                int(left.get("state_version", 0)), int(right.get("state_version", 0))
            ),
            is_locked=locked,
        )


def _serialize_tool_result(result: Any) -> bytes:
    if isinstance(result, (bytes, bytearray)):
        return bytes(result)
    if isinstance(result, str):
        return result.encode("utf-8")
    if hasattr(result, "model_dump"):
        return json.dumps(result.model_dump(mode="json"), default=str).encode("utf-8")
    return json.dumps(result, default=str).encode("utf-8")


class KestToolNode:
    """LangGraph tool-node dispatcher running concurrent branches under copy_context()."""

    def __init__(
        self,
        runtime: Any,
        tools: Sequence[Callable[..., Awaitable[Any] | Any]],
    ) -> None:
        self.runtime = runtime
        self._tool_map: dict[str, Callable[..., Awaitable[Any] | Any]] = {
            getattr(t, "name", getattr(t, "__name__", str(idx))): t for idx, t in enumerate(tools)
        }

    async def _dispatch_one(
        self,
        session: Any,
        call: dict[str, Any],
    ) -> Any:
        tool_name = str(call["name"])
        args = dict(call.get("args", {}))
        handler = self._tool_map.get(tool_name)
        if handler is None and tool_name in self.runtime.ring.current_meta.tool_specs:
            raise KestDeniedError(
                DenialCode.TOOL_UNCLASSIFIED,
                "",
                session.trace_id or ("0" * 32),
                f"no registered handler for tool '{tool_name}'",
            )
        async with self.runtime.guard(session, tool_name, args) as permit:
            if handler is None:
                raise KestDeniedError(
                    DenialCode.TOOL_UNCLASSIFIED,
                    "",
                    session.trace_id or ("0" * 32),
                    f"no registered handler for tool '{tool_name}'",
                )
            res = handler(**args)
            if hasattr(res, "__await__"):
                res = await res
            if permit.is_two_phase:
                await permit.inspect_response(_serialize_tool_result(res))
            return res

    async def ainvoke(
        self,
        state: dict[str, Any],
        *,
        session: Any | None = None,
    ) -> dict[str, Any]:
        calls: list[dict[str, Any]] = list(state.get("tool_calls", []))
        active_session = session or self.runtime.new_session(state.get("session_id"))

        async def _run_in_copy(call: dict[str, Any]) -> Any:
            ctx = contextvars.copy_context()
            coro = self._dispatch_one(active_session, call)
            return await asyncio.create_task(coro, context=ctx)

        results = await asyncio.gather(*[_run_in_copy(c) for c in calls], return_exceptions=True)
        return {"tool_results": results, "session_id": active_session.session_id}
