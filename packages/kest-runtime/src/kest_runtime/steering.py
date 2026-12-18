from __future__ import annotations

from collections.abc import Sequence

from kest_runtime.session import KestSession, ToolSpec


def freeze_initial_tools(
    session: KestSession,
    tools: Sequence[ToolSpec],
    allowed_tools: Sequence[str] | None = None,
) -> tuple[ToolSpec, ...]:
    """Prune tools once before Turn 1 and freeze them to preserve LLM prompt-cache prefixes."""
    if session.frozen_tools is not None:
        return session.frozen_tools
    if allowed_tools is None:
        frozen = tuple(tools)
    else:
        allowed_set = set(allowed_tools)
        frozen = tuple(t for t in tools if t.name in allowed_set)
    session.frozen_tools = frozen
    return frozen
