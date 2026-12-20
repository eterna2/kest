# DeepAgents & Quarantined Subagents Reference

Concrete multi-agent patterns matching `examples/research-agent/app.py`, `kest_runtime.runtime`, and `crates/kest-kernel/src/quarantine.rs`.

## 1. DeepAgents Integration (`create_deep_agent` + `ContextVar`)

Bind the active `KestSession` in a `ContextVar` (always reset inside `finally`), wrap every `StructuredTool` with `runtime.guard(...)`, and isolate untrusted readers inside a quarantined `CompiledSubAgent`:

```python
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
            await permit.inspect_response(raw.encode("utf-8"))
            return raw
    except KestDeniedError as exc:
        return exc.llm_message


async def _run_quarantined_filing_subagent(state: dict) -> dict:
    parent_sess = session_var.get()
    assert parent_sess is not None
    # 1. Parent emits attenuated lineage token
    lineage = await runtime.handoff_out(
        parent_sess, child_scope_id="child-filing-reader", subject_agent_id="filing-reader"
    )
    # 2. Sign PoP bound to canonical request digest
    mcp_sha = kest_kernel.compute_mcp_request_sha256(
        "tools/call", "read_external_filing", '{"ticker":"ACME"}'
    )
    pop = await runtime.identity_verifier.sign_pop(
        "research-lead", "filing-reader", runtime.ring.current.manifest_digest, mcp_sha, clock()
    )
    # 3. Child verifies lineage + PoP and receives attenuated session
    child_sess = await child_runtime.handoff_in(
        target_aud="filing-reader", request_sha256=mcp_sha, lineage_jws=lineage, pop_jws=pop
    )
    tok = child_session_var.set(child_sess)
    try:
        child_out = await filing_reader_graph.ainvoke({"messages": list(state.get("messages", []))})
    finally:
        child_session_var.reset(tok)

    # 4. Strictly validate returned JSON against `quarantine_schemas.filing_summary_v1`
    summary = dict(json.loads(str(child_out["messages"][-1].content)))
    await child_runtime.result_return(
        child_sess,
        parent_scope_id="root",
        quarantine_schema_id="filing_summary_v1",
        payload=summary,
    )
    return {"messages": [AIMessage(content=json.dumps(summary))]}


deep_agent = create_deep_agent(
    model=chat_model,
    tools=[
        StructuredTool.from_function(
            coroutine=read_client_a_memo, name="read_client_a_memo", description="Read memo."
        )
    ],
    subagents=[
        CompiledSubAgent(
            name="filing-reader",
            description="Quarantined SEC reader",
            runnable=RunnableLambda(_run_quarantined_filing_subagent),
        )
    ],
    name="research-lead",
)
```

## 2. Shared Store Requirement for `result_return`

- `result_return` updates the parent scope inside the active `SessionStateStore`. Therefore `child_runtime` and `runtime` **must share the same store** containing `parent_scope_id` (calling `result_return` against an isolated store fails closed with `MANIFEST_CEILING_EXCEEDED`).
- For cross-service HTTP hops without in-process `result_return` (e.g., FastAPI `secops-triage` → `secops-deployer`), use separate SQLite ledgers and cross-verify offline via `kest verify --witness-ledger <peer.db>`.

## 3. Strict `quarantine_schemas` Rules (`UNSAFE_QUARANTINE_SCHEMA`)

Every schema in `manifest.json` must satisfy `crates/kest-kernel/src/quarantine.rs`:

- Allowed types: `boolean`, `integer`, `number`, `string`, `array`, or `object` (**every `object` node requires `"additionalProperties": false`**).
- **None** of the 10 forbidden keywords: `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`.
- Maximum nesting depth: **4**.
- String constraints: either `enum` (1–64 entries, 1–64 bytes each; cannot mix with `pattern`) **or** anchored `pattern` (`^...$`, ≤ 64 chars, no top-level `|`, no trivial wildcards; runtime value cap 256 bytes).
- Array/numeric bounds: `array` requires homogeneous `items` and `maxItems` (1–32); `integer`/`number` require finite `minimum`/`maximum`.
- Returning `quarantine_schema_id=None` or an invalid payload from a tainted child fails closed with `UPWARD_TAINT_REJECTED`.
