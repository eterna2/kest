---
title: FastMCP & MCP v2
description: Wrap MCPServer instances fail-closed with wrap_fastmcp_server, sign Streamable HTTP calls with KestMcpClient, and block header-body smuggling with verify_mcp_http_request.
---

MCP servers frequently expose broad tool catalogs (GitHub, cloud IAM, databases) shared across multiple agents. Without runtime enforcement, any agent connected to the MCP server can invoke any tool — and Streamable HTTP proxies risk **header-body smuggling**, where HTTP headers declare a benign tool (`read_logs`) while the JSON-RPC body executes a privileged mutation (`rotate_prod_secret`).

> **Note (`mcp>=2.0`):** `mcp>=2.0` renamed `FastMCP` to `MCPServer` (`mcp.server.mcpserver.MCPServer`). Kest retains the `wrap_fastmcp_server` name for compatibility.

## Core Helpers (`kest_runtime.adapters.mcp_v2`)

| Helper | Where It Runs | Purpose |
| :--- | :--- | :--- |
| `wrap_fastmcp_server(server, runtime_or_verifier, *, session_getter=None)` | In-process `MCPServer` (`mcp>=2.0`) | Intercepts `call_tool` (denials return `CallToolResult(is_error=True, ...)`) and `read_resource` (`str(uri)` is passed as `tool_id`; denials raise `ResourceError("CAPABILITY_UNAVAILABLE")`). Accepts either a durable `KestRuntime` (2-tx `guard_mcp_call` when paired tokens arrive, or local `session_getter()` / `fastapi.get_current_session()`) or a zero-DB `StatelessMcpVerifier` (Option A; rejects missing paired tokens and `read_resource`). Automatically calls `permit.inspect_response(...)` for `two_phase` MCP tools — do not call it again inside your handler. |
| `StatelessMcpVerifier.from_bundle(...)` | Zero-DB read-only MCP server (`v2.3`) | Verifies paired `Kest-Lineage` + `Kest-PoP` (`ttl <= 30s`) in memory for `store_mode: "stateless_verifier"` charters (`egress_class: "none"`, `mutation_class: "none"`, `max_depth: 0`, no approvals) and signs `_meta["Kest-Receipt"]` (`witnessed_peer: null`) with the server's workload key (no ledger key needed). |
| `KestMcpClient(runtime, *, target_aud)` | Upstream MCP HTTP / STDIO client | Preferred `v2.3` API: `call_tool(..., permit=permit, transport="http" \| "stdio")` reuses `permit.outbound_lineage_jws` (no extra `handoff_out()`), binds `pop_jti` single-use dispatch, and verifies `_meta["Kest-Receipt"]` on return. Standalone `prepare_call_headers(...)` calls `handoff_out(...)` (not pure/idempotent — calling it twice records two handoff ledger entries), signs `PoP` bound to `compute_mcp_request_sha256`, and returns `Kest-Lineage`, `Kest-PoP`, `Mcp-Method`, and (only when `method == "tools/call"`) `Mcp-Name`. Pass `params=call_args` (the tool arguments dict), **not** the outer `{"name": ..., "arguments": ...}` JSON-RPC envelope. |
| `verify_mcp_http_request(*, headers, body_bytes)` | Downstream MCP HTTP endpoint | Rejects JSON-RPC batch arrays, checks `Mcp-Method` (and `Mcp-Name` on `tools/call` only) against the JSON-RPC body (`MCP_HEADER_BODY_MISMATCH`), extracts `kest_hdrs`, and strips `params["_meta"]` Kest keys. **Important:** it does **not** verify `Kest-Lineage` / `Kest-PoP` signatures, pairing, expiry, or replay — always follow up with `await runtime.handoff_in(...)` or `wrap_fastmcp_server`. |

> **`verify_mcp_http_request` caveats:** (1) It validates header-body framing only — it does **not** verify JWS signatures, token pairing, expiry, or replay (`consumed_jtis`). (2) Returned `kest_hdrs` keys are **lowercased** (`"kest-lineage"`, `"kest-pop"`). (3) HTTP headers override `_meta` if both are present. (4) `strip_kest_meta` strips only `params["_meta"]`, **not** `params["arguments"]["_meta"]` (unlike `wrap_fastmcp_server`). (5) It skips `Mcp-Name` validation for non-`tools/call` methods such as `resources/read`.

## Realistic Server + Client + Smuggling Check

```python
import json
from contextvars import ContextVar
import kest_kernel
from mcp.server.mcpserver import MCPServer
from kest import DenialCode, KestDeniedError, KestSession
from kest_runtime.adapters.mcp_v2 import (
    KestMcpClient,
    verify_mcp_http_request,
    wrap_fastmcp_server,
)

# `runtime` and `deployer_runtime` come from bundle setup; see `examples/snippets/mcp-server/main.py`
# for the full runnable script. `read_logs` must be declared in `manifest.json`.
async def run_mcp_demo(runtime, deployer_runtime) -> None:
    # 1. Wrap MCPServer in-process — unbound calls fail closed automatically
    session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
    mcp_server = MCPServer("kest-demo-mcp")

    @mcp_server.tool(name="read_logs")
    async def mcp_read_logs(service: str = "prod-api") -> str:
        return json.dumps({"service": service, "status": "healthy"})

    wrap_fastmcp_server(mcp_server, runtime, session_getter=session_var.get)

    # Unbound call returns CallToolResult(is_error=True, content=[TextContent(type="text", text="CAPABILITY_UNAVAILABLE")])
    unbound = await mcp_server.call_tool("read_logs", {"service": "prod-api"})

    # Bound call executes under runtime.guard()
    session = runtime.new_session("sess-mcp-001")
    tok = session_var.set(session)
    try:
        ok = await mcp_server.call_tool("read_logs", {"service": "prod-api"})
    finally:
        session_var.reset(tok)

    # 2. Client prepares signed Streamable HTTP headers.
    # Pass `params=call_args` (tool args dict), NOT {"name": ..., "arguments": ...}
    # (see /reference/adapters/). Note: calls handoff_out() on every invocation.
    mcp_client = KestMcpClient(runtime, target_aud="secops-deployer")
    call_args = {"service": "prod-api"}
    headers = await mcp_client.prepare_call_headers(
        session,
        child_scope_id="mcp-hop",
        subject_agent_id="secops-deployer",
        method="tools/call",
        target="read_logs",
        params=call_args,
    )

    # 3. Downstream server verifies headers match the JSON-RPC body verbatim
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_logs", "arguments": call_args},
    }).encode("utf-8")
    method, target, parsed_args, kest_hdrs = verify_mcp_http_request(headers=headers, body_bytes=body)
    # `verify_mcp_http_request` does NOT verify signatures/pairing/expiry/replay.
    # Complete verification via `handoff_in` using lowercased `kest_hdrs` keys:
    req_sha = kest_kernel.compute_mcp_request_sha256(method, target, json.dumps(parsed_args))
    child_sess = await deployer_runtime.handoff_in(
        target_aud="secops-deployer",
        request_sha256=req_sha,
        lineage_jws=kest_hdrs["kest-lineage"],
        pop_jws=kest_hdrs["kest-pop"],
    )

    # 4. Smuggled body (`rotate_prod_secret` behind `read_logs` headers) fails closed
    smuggled_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "rotate_prod_secret", "arguments": {}},
    }).encode("utf-8")
    try:
        verify_mcp_http_request(headers=headers, body_bytes=smuggled_body)
    except KestDeniedError as exc:
        assert exc.code is DenialCode.MCP_HEADER_BODY_MISMATCH
```

## Production Multi-Replica Deployment (`durable` vs. `stateless_verifier`)

Kest `v2.3` (Spec 2) supports two org-signed MCP server profiles (`AgentCharter.store_mode`, `schema_version: "2.3"`):

| Profile | Runtime | Database | Allowed Tools & Guarantees |
| :--- | :--- | :--- | :--- |
| **`store_mode: "durable"`** *(default)* | `KestRuntime` + `PostgresCoalescedStore` (or `SqliteCoalescedStore`) | Shared PostgreSQL (or local SQLite) | All tools including mutations, egress, and forwarded `Kest-Approval` (`target_aud`). Serializes concurrent calls behind per-session row locks, burns `pop_jti` / `approval_jti` once, anchors `witnessed_peer` links, and returns `_meta["Kest-Receipt"]`. |
| **`store_mode: "stateless_verifier"`** *(Option A)* | `StatelessMcpVerifier` (zero DB) | **None** | Strictly read-only, non-egressing tools (`mutation_class: "none"`, `egress_class: "none"`, `max_depth: 0`, `allow_ephemeral_children: false`, no `approval_jws`, no `remote_aud` chaining). Enforces PoP TTL `<= 30s` (`15s` clock skew) and returns signed `_meta["Kest-Receipt"]` (`witnessed_peer: null`) folded by the calling agent's durable store. |

> **PoP TTL for `stateless_verifier` servers:** `LocalKeyPopVerifier` defaults to `ttl_seconds=120`. When calling a `stateless_verifier` server, configure `LocalKeyPopVerifier(workload_signer, ttl_seconds=30)` so `pop.exp - pop.iat <= 30`.

### `v2.3` Cross-Service `Kest-Approval`, `Kest-Receipt` & `remote_aud`

- Declare `remote_aud: "<server-agent-id>"` on calling agents' remote `ToolSpec`s under `schema_version: "2.3"` so `KestRuntime.guard(...)` signs outbound `Kest-Lineage` inside Tx 1, validates `target_aud`, and **requires** a valid `_meta["Kest-Receipt"]` (`application/kest-receipt+jws`, `<= 4_096` bytes) before returning bytes to the LLM (failing closed in both `shadow` and `enforce` modes on `RECEIPT_MISSING` / `RECEIPT_VERIFICATION_FAILED`).
- Forward human break-glass approvals to durable MCP servers with `target_aud: "<server-agent-id>"` under `schema_version: "2.3"`; `verify_mcp_http_request` strips `Kest-Approval` and rejects differing HTTP header vs. `_meta` token values with `MCP_HEADER_BODY_MISMATCH`.
- Use `KestMcpClient.call_tool(..., permit=permit, transport="http" | "stdio")` inside `async with runtime.guard(...) as permit:` so `Kest-Lineage` comes from `permit.outbound_lineage_jws` (no extra `handoff_out()`), `permit.bind_mcp_call(...)` enforces single-use dispatch, and post-dispatch transport errors commit `RECEIPT_MISSING` immediately.

### `v2.3` Stateless & Durable Example (`Kest-Receipt` + Sanitized Logs)

Give each MCP server its own Ed25519 workload key in `manifest.agents[agent_id].identities` (`stateless_verifier` servers need **no** `ledger_verifiers` key or database store) and cap caller PoP TTL at `30s`:

```python
import json
from mcp.server.mcpserver import MCPServer
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestRuntime,
    PostgresCoalescedStore,
    StatelessMcpVerifier,
)
from kest_runtime._mcp_wire import extract_mcp_receipt
from kest_runtime.adapters.mcp_v2 import (
    KestMcpClient,
    verify_mcp_http_request,
    wrap_fastmcp_server,
)
from kest_runtime.identity.pop import LocalKeyPopVerifier

# Caller caps PoP TTL at <= 30s so calls satisfy stateless_verifier (Option A)
orch_pop = LocalKeyPopVerifier(bundle["workload_signer"], ttl_seconds=30)

# 1. Stateless MCP server (zero DB, witnessed_peer: null)
mcp_ro_verifier = StatelessMcpVerifier.from_bundle(
    trust_json, manifest_jws, policy_jws, "mcp-ro", mcp_ro_signer, clock=clock
)
mcp_ro_server = MCPServer("mcp-ro")

@mcp_ro_server.tool(name="kb_lookup")
async def kb_lookup(topic: str = "stateless-mcp") -> str:
    return json.dumps({"topic": topic, "source": "kb://security-handbook"})

wrap_fastmcp_server(mcp_ro_server, mcp_ro_verifier)

# 2. Durable MCP server (isolated PostgreSQL partition, witnessed_peer linked)
dur_store = PostgresCoalescedStore.from_conninfo(
    pg_runtime_dsn, schema=pg_schema, agent_id="mcp-durable", max_size=4
)
await dur_store.initialize()
mcp_dur_rt = KestRuntime.from_bundle(
    trust_json, manifest_jws, policy_jws,
    agent_id="mcp-durable",
    workload_signer=mcp_durable_signer,
    ledger_signer=mcp_durable_ledger_signer,
    coordinator=CoalescedCommitCoordinator(dur_store),
    clock=clock,
)
mcp_dur_server = MCPServer("mcp-durable")

@mcp_dur_server.tool(name="record_ticket")
async def record_ticket(title: str, severity: str = "low") -> str:
    return json.dumps({"status": "recorded", "title": title, "severity": severity})

wrap_fastmcp_server(mcp_dur_server, mcp_dur_rt)

# 3. Caller dispatches via guard() + KestMcpClient.call_tool() and verifies Kest-Receipt
mcp_ro_client = KestMcpClient(orch_rt, target_aud="mcp-ro")
async with orch_rt.guard(sess, "kb_lookup", {"topic": "stateless-mcp"}) as permit:
    async def _dispatch(name: str, clean_args: dict, headers: dict[str, str]):
        body = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": clean_args},
        }).encode("utf-8")
        verify_mcp_http_request(headers=headers, body_bytes=body)
        meta = {k: v for k, v in headers.items() if k.startswith("Kest-")}
        return await mcp_ro_server.call_tool(name, {**clean_args, "_meta": meta})

    res = await mcp_ro_client.call_tool(
        sess, _dispatch, name="kb_lookup",
        arguments={"topic": "stateless-mcp"}, transport="http", permit=permit,
    )
    receipt_jws = extract_mcp_receipt(res)
```

### Sanitized MCP Logs & Session Prefix Hygiene

When surfacing MCP telemetry in app UIs or logs (like the workbench's **MCP Logs** tab):

- **Log metadata only:** record `verifier_mode`, `decision`, `denial_code`, `receipt_size_bytes`, `receipt_kid`, `added_taints`, `observed_zones`, `caller_entry_id` (`permit.entry_id`), `witnessed_peer_entry_id`, `pop_ttl_seconds`, `header_body_verified`, and request header / `_meta` **key names**.
- **Never log sensitive wire values:** omit raw request arguments, tool response payloads, `CANARY_SECRET` / API keys, raw `Kest-Receipt` / `Kest-Lineage` / `Kest-PoP` JWS tokens (`eyJ...`), and raw `pop_jti` values.
- **Unifying durable MCP audit views:** durable MCP servers store rows under `mcp:<len>:<caller_agent_id>:<session_id>` (for example `mcp:12:orchestrator:chat-...`) so multiple callers never collide. Query both the caller `session_id` and the prefixed server ID when rendering a single conversation view.

### `v2.2 -> v2.3` Upgrade Order

1. Upgrade all calling agents, MCP servers, and `kest verify` / `kest explain` binaries to `v2.3` (they continue accepting legacy `schema_version: "2.0"` manifests and local single-hop approvals).
2. Publish `schema_version: "2.3"` manifests introducing `store_mode` and `remote_aud` (older `v2.2.x` pods fail closed rather than silently dropping unknown fields).
3. Issue `schema_version: "2.3"` cross-service approvals with `target_aud`.
4. To migrate a server from `"stateless_verifier"` to `"durable"` with zero downtime, deploy durable `KestRuntime` pods first (allowed even while the manifest says `"stateless_verifier"`), then flip `store_mode` to `"durable"` and bump `bundle_epoch`.

See [Choosing a Store](/guides/choosing-a-store/) and [PostgreSQL Stateless Deployments](/guides/postgres-deployments/).

## Common Pitfalls

- **Passing the outer JSON-RPC `params` envelope to `prepare_call_headers`:** Always pass `params=call_args` (just the tool arguments dict), **not** `{"name": "read_logs", "arguments": call_args}`; otherwise `compute_mcp_request_sha256` mismatches the downstream verification digest (`MANIFEST_POP_FAILED`).
- **Stopping after `verify_mcp_http_request` without calling `handoff_in`:** `verify_mcp_http_request` only checks header-body framing and extracts lowercased `kest_hdrs`; you must still verify signatures, expiry, pairing, and replay via `handoff_in(...)` (or `wrap_fastmcp_server`).
- **Sending JSON-RPC batch arrays (`[{...}, {...}]`):** `verify_mcp_http_request` rejects non-object JSON-RPC payloads with `MCP_HEADER_BODY_MISMATCH` to prevent smuggling multiple tool calls behind one header signature.
- **Forgetting to bind `session_var` in a `finally` block:** Unbound calls fail closed with `EXECUTION_PERMIT_MISSING` (masked as `is_error=True`, `"CAPABILITY_UNAVAILABLE"`).
- **Assuming MCP tools can bypass `manifest.json`:** Even if `@mcp_server.tool(name="merge_pr")` is registered on the server, omitting `merge_pr` from the agent's signed manifest rejects the call before the Python handler executes.

## Runnable Examples & Next Steps

- **Full FastMCP server + `KestMcpClient` + smuggling block:** [MCP v2 Server & Client Proofs](/examples/mcp-server/)
- **MCP wrapped inside a real DevSecOps agent:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Multi-replica PostgreSQL deployment (`v2.3` 18-turn demo incl. `mcp-ro` + `mcp-durable` + `MCP Logs`):** [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)
- **New `v2.3` Engineering Blog & Video Walkthrough:** [Kest v2.3: Stateless & Durable MCP Over One Wire Protocol](/blog/kest-v2-3-stateless-and-durable-mcp/)
- **OWASP & Handoff Deep Dive:** [Hardening MCP & Multi-Agent Handoffs](/blog/hardening-mcp-and-multi-agent-handoffs/)
- **Next:** [Subagents & Quarantined Returns](/guides/subagents-and-lineage/)
