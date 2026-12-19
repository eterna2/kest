# LangGraph Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.langgraph` and `examples/langgraph-fanout/main.py`.

## 1. Lineage Graph State & Reducer (`LineageState`, `Lineage.merge`)

Store session coordinates inside your LangGraph `TypedDict` state and use `Lineage.merge` to merge parallel `Send()` branches conservatively:

```python
import operator
from typing import Annotated, Any, TypedDict
from kest import KestDeniedError
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

class ResearchGraphState(TypedDict):
    session_id: str
    coi_zones: list[str]
    lineage: Annotated[LineageState, Lineage.merge]
    branch_outputs: Annotated[list[str], operator.add]
```

### `Lineage.merge(left, right)` Rules

- Unions `taints` deterministically without dropping any prior taint.
- Merges `coi_locks` per conflict-of-interest group; if two parallel branches touch incompatible zones in the same COI group, `is_locked` becomes `True`.
- Preserves the maximum `state_version` and propagates `is_locked` monotonically.

## 2. Compiled `StateGraph` + `Send()` Fan-Out + `KestToolNode`

Always replace raw `langgraph.prebuilt.ToolNode` with `KestToolNode(runtime, tools)` (**`runtime` first, `tools` sequence second**):

```python
def build_graph(runtime, session):
    tool_node = KestToolNode(runtime, tools=[read_public_feed, write_internal_draft])

    def fan_out(state: ResearchGraphState) -> list[Send]:
        return [
            Send(
                "worker",
                {
                    "session_id": state["session_id"],
                    "coi_zones": [zone],
                    "lineage": state["lineage"],
                    "branch_outputs": [],
                },
            )
            for zone in state["coi_zones"]
        ]

    async def worker(state: ResearchGraphState) -> dict[str, Any]:
        zone = state["coi_zones"][0]
        out = await tool_node.ainvoke(
            {
                "tool_calls": [
                    {"name": "read_public_feed", "args": {"q": zone}},
                    {"name": "write_internal_draft", "args": {"title": f"memo-{zone}"}},
                ]
            },
            session=session,
        )
        safe_outputs = [
            item.llm_message if isinstance(item, KestDeniedError) else str(item)
            for item in out["tool_results"]
        ]
        return {
            "lineage": LineageState(
                session_id=state["session_id"],
                scope_id="root",
                coi_locks={"clients": zone},
                taints=["untrusted_input"],
                state_version=1,
                is_locked=False,
            ),
            "branch_outputs": safe_outputs,
        }

    builder = StateGraph(ResearchGraphState)
    builder.add_node("worker", worker)
    builder.add_conditional_edges(START, fan_out, ["worker"])
    builder.add_edge("worker", END)
    return builder.compile()
```

### Key Behavioral Guarantees

- **Per-Branch Denial Isolation (`return_exceptions=True`):** `KestToolNode.ainvoke` runs concurrent tool calls under `contextvars.copy_context()` and captures `KestDeniedError` in `out["tool_results"]` instead of crashing sibling branches. Convert denied items to `item.llm_message` (`"CAPABILITY_UNAVAILABLE"`).
- **Persistent Multi-Turn `KestSession`:** Reuse the same `session_id` (`runtime.new_session(stable_conversation_id)`) across every graph turn — never reset `session_id = uuid4()` per turn.
- **Unregistered Tool Fail-Closed:** Invoking a tool name missing from `tool_node` or `manifest.tool_registry` fails closed with `KestDeniedError(DenialCode.TOOL_UNCLASSIFIED, ...)`.
