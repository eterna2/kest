# LangGraph Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.langgraph`.

## 1. Lineage Graph State & Reducer (`LineageState`, `Lineage.merge`)

Store session coordinates inside your LangGraph `TypedDict` state and use `Lineage.merge` to merge parallel `Send()` branches conservatively:

```python
from typing import Annotated
from typing_extensions import TypedDict
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState

class AgentGraphState(TypedDict):
    lineage: Annotated[LineageState, Lineage.merge]
    messages: list[str]
```

### `Lineage.merge(left, right)` Rules

- Unions `taints` deterministically without dropping any prior taint.
- Merges `coi_locks` per conflict-of-interest group; if two parallel branches touch incompatible zones in the same COI group, `is_locked` becomes `True`.
- Preserves the maximum `state_version` (`state_version` monotonic watermark) and propagates `is_locked` monotonically.

## 2. Guarded Tool Node (`KestToolNode`)

Always replace raw `langgraph.prebuilt.ToolNode` with `KestToolNode(runtime, tools)` (**`runtime` is the first argument, `tools` is the second argument**):

```python
from kest_runtime.adapters.langgraph import KestToolNode

# `runtime` first, `tools` sequence second:
tool_node = KestToolNode(runtime, [read_email, read_client_a_memo, send_email])
```

### Key Behavioral Guarantees

- **Parallel Context Preservation:** `KestToolNode` dispatches concurrent tool calls with `asyncio.gather(...)` under `contextvars.copy_context()`, isolating per-branch `ExecutionPermit` contextvars while sharing `SqliteCoalescedStore`'s `BEGIN IMMEDIATE` serialization so parallel Chinese Wall races allow at most one conflicting branch (`CHINESE_WALL_CONFLICT` for the loser).
- **Persistent Multi-Turn `KestSession`:** Reuse the same `session_id` (`runtime.new_session(stable_conversation_id)`) across every graph turn. Never generate a fresh `uuid4()` session ID per turn—`kest audit runtime` negative probes fail immediately if turn-1 taint fails to block turn-3 exfiltration.
- **Unregistered Tool Fail-Closed:** Invoking a tool name missing from `tool_node` or `manifest.tool_registry` fails closed with `KestDeniedError(DenialCode.TOOL_UNCLASSIFIED, ...)`.
