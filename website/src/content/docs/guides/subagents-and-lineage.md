---
title: Subagents & Cross-Hop Lineage
description: Delegate safely across subagent boundaries with handoff_out, handoff_in, proof-of-possession, and quarantined returns.
---

Enterprise agents frequently delegate work across specialized worker agents (over Python calls, FastAPI HTTP services, or MCP v2). Kest tracks the entire causal DAG across boundaries so a subagent can never wash away untrusted taint or exceed its parent's COI lock.

## Outbound Handoff (`handoff_out`)

When parent `research-lead` spawns `filing-reader`:

```python
lineage_jws = await runtime.handoff_out(
    parent_session,
    child_scope_id="scope-filing-1",
    subject_agent_id="filing-reader",
)
```

`crates/kest-kernel` checks:
- `filing-reader` exists in manifest `agents` (`SUBAGENT_UNCHARTERED` otherwise).
- `remaining_depth > 0` (`MAX_DEPTH_EXCEEDED` otherwise).
- `lineage_jws` encapsulates the parent's active taints, COI locks, monotonic attenuation bounds, and causal parent digest.

## Inbound Verification (`handoff_in`)

On the receiving service (`KestMiddleware` or custom RPC boundary), compute the canonical request hash (`compute_http_request_sha256` or `compute_mcp_request_sha256`) and pass both `lineage_jws` and `pop_jws`:

```python
child_session = await child_runtime.handoff_in(
    target_aud="filing-service",
    request_sha256=req_sha,
    lineage_jws=lineage_jws,
    pop_jws=pop_jws,
)
```

## Quarantined Return (`result_return`)

To prevent an untrusted reader subagent from injecting raw prompt strings back into a privileged parent, enforce `require_quarantined_return: true` and validate outputs against a strict JSON Schema (`additionalProperties: false`):

```python
await child_runtime.result_return(
    child_session,
    parent_scope_id="root",
    quarantine_schema_id="filing_summary_v1",
    payload={"sentiment": "NEUTRAL", "fiscal_year": 2025, "ticker": "ACME"},
)
```

Schema violations or unauthorized upward taints fail closed with `UPWARD_TAINT_REJECTED`.

> **Shared store requirement:** `result_return` updates the parent scope inside the active `SessionStateStore`, so `child_runtime` must share the store containing `parent_scope_id` (as shown in `examples/research-agent/run_e2e.py`). Calling `result_return` against an isolated store populated only via `handoff_in` fails closed with `MANIFEST_CEILING_EXCEEDED` because the parent scope tree is absent.
