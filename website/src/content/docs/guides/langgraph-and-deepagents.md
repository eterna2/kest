---
title: LangGraph & DeepAgents
description: Wire Kest into compiled LangGraph StateGraphs with Send() parallel fan-out and KestToolNode, and supervise DeepAgents with quarantined CompiledSubAgents.
---

Multi-step agent frameworks introduce two extra failure modes: **parallel branches merging conflicting tenant locks** and **untrusted subagents laundering prompt injections back to a supervisor**. This guide covers both **LangGraph** and **DeepAgents** patterns used in Kest's runnable examples.

---

## Part 1: LangGraph (`StateGraph` + `Send()` + `KestToolNode`)

Kest ships `KestToolNode`, `Lineage`, and `LineageState` in `kest_runtime.adapters.langgraph`:

- **`KestToolNode(runtime, tools=[...])`** runs concurrent `tool_calls` via `asyncio.gather(..., return_exceptions=True)` where each task runs in its own `contextvars.copy_context()` copy — so parallel tool calls never collide on `_ACTIVE_PERMIT`. It expects **plain Python sync/async callables** (calling `handler(**args)` directly — passing a LangChain `StructuredTool` raises `TypeError`) and automatically calls `permit.inspect_response(...)` for `two_phase` tools.
- **`Lineage.merge`** is a synchronous state reducer for `Annotated[LineageState, Lineage.merge]`: it deduplicates/unions `taints`, keeps the max `state_version`, and sets `is_locked = True` fail-closed whenever two parallel branches hold conflicting `coi_locks` for the same group.

> **Which pattern should I pick?** Use **Part 1 (`KestToolNode`)** for compiled LangGraph nodes dispatching plain Python callables in parallel `Send()` branches. Use **Part 2 (`StructuredTool` + `runtime.guard()`)** for LLM-invoked tools, `DeepAgents`, or quarantined `CompiledSubAgent` delegation.

### Compiled `StateGraph` with Parallel `Send()` Fan-Out

```python
# Full runnable setup and tool functions: `examples/snippets/langgraph-fanout/main.py`
import operator
from typing import Annotated, Any, TypedDict
from kest import DenialCode, KestDeniedError
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

class ResearchGraphState(TypedDict):
    session_id: str
    coi_zones: list[str]
    lineage: Annotated[LineageState, Lineage.merge]
    branch_outputs: Annotated[list[str], operator.add]

def build_graph(runtime, store, session, now: int):
    tool_node = KestToolNode(
        runtime,
        tools=[read_public_feed, read_client_a_memo, read_client_b_memo],
    )
    zone_tools = {
        "Client_A": "read_client_a_memo",
        "Client_B": "read_client_b_memo",
    }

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
                    {"name": zone_tools[zone], "args": {"doc": f"memo-{zone}"}},
                ]
            },
            session=session,
        )
        safe_outputs = [
            item.llm_message if isinstance(item, KestDeniedError) else str(item)
            for item in out["tool_results"]
        ]
        saw_conflict = any(
            isinstance(item, KestDeniedError) and item.code is DenialCode.CHINESE_WALL_CONFLICT
            for item in out["tool_results"]
        )
        # In production graphs, call `runtime.clock()` inside `worker` instead of
        # capturing a static `now` integer at graph build time.
        snapshot = await store.get_snapshot(session.session_id, session.scope_id, now)
        return {
            "lineage": LineageState(
                session_id=state["session_id"],
                scope_id=session.scope_id,
                coi_locks=dict(snapshot.coi_locks) if snapshot is not None else {},
                taints=(
                    sorted(snapshot.scope_taints.get(session.scope_id, {}).keys())
                    if snapshot is not None
                    else []
                ),
                state_version=snapshot.state_version if snapshot is not None else 0,
                is_locked=(snapshot.is_locked if snapshot is not None else False) or saw_conflict,
            ),
            "branch_outputs": safe_outputs,
        }

    builder = StateGraph(ResearchGraphState)
    builder.add_node("worker", worker)
    builder.add_conditional_edges(START, fan_out, ["worker"])
    builder.add_edge("worker", END)
    return builder.compile()
```

### Handling Per-Branch Denials

Because `KestToolNode.ainvoke` uses `return_exceptions=True`, one denied tool does not crash unrelated sibling results. `KestToolNode` returns raw values or `KestDeniedError` exceptions in `out["tool_results"]` — **not** LangGraph `ToolMessage` objects automatically — so wrap them yourself if feeding results back into an LLM node:

```python
from langchain_core.messages import ToolMessage

tool_messages = [
    ToolMessage(
        content=item.llm_message if isinstance(item, KestDeniedError) else str(item),
        tool_call_id=call_id,
    )
    for call_id, item in zip(call_ids, out["tool_results"], strict=True)
]
```

If two parallel `Send()` branches return `{"lineage": LineageState(..., coi_locks={"clients": "Client_A"})}` and `{"lineage": LineageState(..., coi_locks={"clients": "Client_B"})}`, `Lineage.merge` automatically sets `state["lineage"]["is_locked"] = True`.

---

## Part 2: DeepAgents (`create_deep_agent` + Quarantined `CompiledSubAgent`)

There is no separate `deepagents` adapter class — you integrate directly using `ContextVar` session binding, `StructuredTool` wrappers around `runtime.guard(...)`, and a quarantined `CompiledSubAgent` executing `handoff_out` → `handoff_in` → `result_return`:

```python
# Full runnable setup and variables: `examples/end-to-end/research-agent/app.py`
import asyncio
import contextvars
import json
from contextvars import ContextVar
from deepagents import CompiledSubAgent, create_deep_agent
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import StructuredTool
import kest_kernel
from kest import KestDeniedError, KestSession

session_var: ContextVar[KestSession | None] = ContextVar("kest_session", default=None)
child_session_var: ContextVar[KestSession | None] = ContextVar("kest_child_session", default=None)

async def read_client_a_memo(doc: str = "helios-brief") -> str:
    session = session_var.get()
    if session is None:
        return "CAPABILITY_UNAVAILABLE"
    try:
        async with runtime.guard(session, "read_client_a_memo", {"doc": doc}) as permit:
            raw = load_memo(doc)
            # Mandatory for `two_phase` tools; optional for static tools (checks
            # `max_response_bytes` instead of committing `b""` on exit).
            await permit.inspect_response(raw.encode("utf-8"))
            return raw
    except KestDeniedError as exc:
        return exc.llm_message

async def _run_quarantined_filing_subagent(state: dict) -> dict:
    parent_sess = session_var.get()
    assert parent_sess is not None
    lineage = await runtime.handoff_out(
        parent_sess, child_scope_id="child-filing-reader", subject_agent_id="filing-reader"
    )
    # Derive `params_json` from the actual delegated request rather than hardcoding it.
    mcp_sha = kest_kernel.compute_mcp_request_sha256(
        "tools/call", "read_external_filing", '{"ticker":"ACME"}'
    )
    pop = await runtime.identity_verifier.sign_pop(
        "research-lead",
        "filing-reader",
        parent_sess.pinned_manifest_digest or runtime.ring.current.manifest_digest,
        mcp_sha,
        clock(),
    )
    child_sess = await child_runtime.handoff_in(
        target_aud="filing-reader", request_sha256=mcp_sha, lineage_jws=lineage, pop_jws=pop
    )

    async def _invoke_child() -> dict:
        tok = child_session_var.set(child_sess)
        try:
            res = await filing_reader_graph.ainvoke(
                {"messages": list(state.get("messages", []))}
            )
            return dict(res)
        finally:
            child_session_var.reset(tok)

    child_out = await asyncio.create_task(_invoke_child(), context=contextvars.copy_context())

    summary = dict(json.loads(str(child_out["messages"][-1].content)))
    await child_runtime.result_return(
        child_sess, parent_scope_id="root", quarantine_schema_id="filing_summary_v1", payload=summary
    )
    return {"messages": [AIMessage(content=json.dumps(summary))]}

deep_agent = create_deep_agent(
    model=chat_model,
    tools=[StructuredTool.from_function(coroutine=read_client_a_memo, name="read_client_a_memo", description="Read memo.")],
    subagents=[CompiledSubAgent(name="filing-reader", description="Quarantined SEC reader", runnable=RunnableLambda(_run_quarantined_filing_subagent))],
    name="research-lead",
)
```

In `manifest.json`, give the quarantined `filing-reader` child `"allowed_egress_classes": ["none"]` and `"max_depth": 0`, and give the parent `"max_depth": 1` (or higher) with `"filing_summary_v1"` in `"allowed_quarantine_schemas"`. For `result_return` to update the parent scope cleanly, `child_runtime` and `runtime` must share the same `SessionStateStore` (see [Subagents & Quarantined Returns](/guides/subagents-and-lineage/)). When sharing a `SqliteCoalescedStore` or `PostgresCoalescedStore` (see [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)), pass `bind_store_identity=False` on `child_runtime = KestRuntime.from_bundle(...)` so store ownership stays bound to the parent workload (otherwise `configure_identity()` raises `ValueError`).

## Common Pitfalls

- **Passing `StructuredTool` objects or double-inspecting inside `KestToolNode`:** `KestToolNode` calls `handler(**args)` directly on plain Python sync/async callables (raising `TypeError` on LangChain `StructuredTool` instances) and already calls `permit.inspect_response(...)` for `two_phase` tools — do not call it again inside the tool function.
- **Using a narrower `Send()` payload TypedDict without matching `StateGraph` schema:** Either pass the full `ResearchGraphState` dict in `Send(...)` (as shown above) so `mypy --strict` verifies node signatures cleanly, or configure a dedicated input schema supported by your installed `langgraph` version.
- **Returning raw `KestDeniedError` objects to the LLM:** Convert exceptions from `KestToolNode`'s `tool_results` list into `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`).
- **Forgetting `reset(tok)` on `ContextVar`:** Always pair `tok = session_var.set(session)` with `try: ... finally: session_var.reset(tok)` (as in `_invoke_child` above and `examples/end-to-end/research-agent/app.py`) so concurrent async tasks never inherit a stale session.

## Runnable Examples & Next Steps

- **Compiled LangGraph `StateGraph` + `Send()` + `KestToolNode`:** [LangGraph Parallel Fan-Out](/examples/langgraph-fanout/)
- **Full LangGraph DevSecOps triage agent:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Full DeepAgents M&A research desk + blog walkthrough:** [Enterprise Research Agent (E2E)](/examples/research-agent/) · [Blog: Anatomy of a Hardened Research Agent](/blog/anatomy-of-a-hardened-research-agent/)
- **Related blueprints:** [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/) · [Quarantined Subagent Return](/examples/quarantined-subagent-return/) · [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/)
- **Next:** [FastMCP & MCP v2](/guides/mcp-v2/)
