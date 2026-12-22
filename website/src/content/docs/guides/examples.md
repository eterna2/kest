---
title: Examples
description: Browse all 14 runnable examples organized into 11 single-file concept snippets (examples/snippets/) and 3 full end-to-end applications (examples/end-to-end/).
---

All **14 runnable examples** are organized into two tiers under [`examples/`](https://github.com/eterna2/kest/tree/main/examples/) and synced verbatim into `kest.sh`:

- **Concept Snippets (`examples/snippets/`)** — 11 self-contained, single-file `main.py` offline demos teaching one Kest capability each.
- **End-to-End Applications (`examples/end-to-end/`)** — 3 multi-component reference apps (`research-agent`, `devsecops-agent`, and `postgres-workbench`).

## Concept Snippets (`examples/snippets/`)

| Developer Goal | Example | What You'll See |
| :--- | :--- | :--- |
| **Guard my first Python agent** | [Minimal Quickstart](/examples/minimal-quickstart/) | Top-level `from kest import ...`, realistic `TOOLS` + `dispatch_tool` choke point (`read_logs` allowed, `merge_pr` blocked with `TOOL_UNCLASSIFIED`, `read_external_pr` → `grant_iam_role` blocked with `CONFUSED_DEPUTY_BLOCK`), offline `verify_ledger_files` and `explain_session`. |
| **Override `permit` with Cedar `forbid`** | [Cedar Forbid Override](/examples/cedar-forbid-override/) | Minimal self-contained `permit` + `forbid` policy: `web_search` is allowed on a clean session, then `org:forbid-web-search-after-sensitive` overrides `permit` once `sensitive_data` taint is active, denying with `CEDAR_DEFAULT_DENY`. |
| **Enforce two-phase Chinese Walls** | [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/) | JSON-pointer response extraction (`POST_RESPONSE_ZONE_VIOLATION`) and permanent anti-oracle `SESSION_LOCKED` on a shared multi-tenant search tool. |
| **Approve a tainted action once** | [Break-Glass v2.0 Approvals](/examples/break-glass-approval/) | Four tested Confused Deputy + approval steps: no receipt (`CONFUSED_DEPUTY_BLOCK`), legacy `v1.0` rejection (`APPROVAL_SIGNER_UNTRUSTED`), single-use `v2.0` allow, and replay block (`APPROVAL_REPLAYED`). |
| **Isolate untrusted subagent text** | [Quarantined Subagent Return](/examples/quarantined-subagent-return/) | `handoff_out` → `handoff_in` → `result_return` rejecting raw free-form prose (`UPWARD_TAINT_REJECTED`) while keeping the parent clean on strict `quarantine_schemas` JSON. |
| **Protect a FastAPI microservice** | [FastAPI Service & PoP Handoff](/examples/fastapi-service/) | `KestMiddleware`, `get_current_session()`, `Kest-Lineage` + `Kest-PoP` verification, and opaque HTTP `403 CAPABILITY_UNAVAILABLE` JSON. |
| **Run parallel LangGraph branches** | [LangGraph Parallel Fan-Out](/examples/langgraph-fanout/) | Real compiled `StateGraph` + `Send()` fan-out, `KestToolNode` per-branch denial isolation (`return_exceptions=True`), and `Annotated[LineageState, Lineage.merge]` locking conflicting COI branches. |
| **Lock down a FastMCP server** | [MCP v2 Server & Client Proofs](/examples/mcp-server/) | `wrap_fastmcp_server`, unbound fail-closed rejection, `KestMcpClient` PoP headers, and `MCP_HEADER_BODY_MISMATCH` smuggling block. |
| **Roll out policies zero-downtime** | [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/) | `ShadowAllow`, `SHADOW_WINDOW_EXPIRED`, live `reload_bundle`, `BUNDLE_ROLLBACK_DETECTED`, enforced `CHINESE_WALL_CONFLICT`, `revocation_epoch` grace-slot clearing, and `explain_session`. |
| **Wire CI security & policy gates** | [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/) | Real `kest` CLI runs: `dev-keygen`, `manifest verify`, `policy check` regression/widening detection, `audit static` bypass scan, `audit runtime` pytest tripwire, and `skills install`. |
| **Operate rotated SQLite ledgers & SIEM tailing** | [SQLite Ledger Lifecycle & SIEM](/examples/sqlite-ledger-lifecycle/) | `RotationConfig` generation rotation, verified `ArchiveSink` + local unlink, `SESSION_LOCKED` TTL sealing, online `backup_live_state()`, 14-key `health_status()`, offline `OtlpHttpJsonLogSink` (`httpx.MockTransport`), deleted-prefix detection, `--allow-archived-prefix`, and cross-generation `explain_session`. |

## End-to-End Applications (`examples/end-to-end/`)

| Developer Goal | Example | What You'll See |
| :--- | :--- | :--- |
| **Full multi-agent research desk (DeepAgents)** | [Enterprise Research Agent (E2E)](/examples/research-agent/) | `deepagents.create_deep_agent` + quarantined `CompiledSubAgent` (`UJ-RES-09`): Turn-1 tool freeze, Lethal Trifecta, two-phase CRM scanning (`POST_RESPONSE_ZONE_VIOLATION` + `SESSION_LOCKED`), `UPWARD_TAINT_REJECTED`, `KestMiddleware` writer handoff. |
| **Full incident-triage agent (LangGraph + MCP)** | [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) | Compiled LangGraph `StateGraph` + wrapped `MCPServer` (`UJ-OPS-08`): Confused Deputy, single-use `approval_jws` + replay/tamper checks, HTTP `302`/IMDS SSRF blocks, MCP smuggling, and bidirectional `--witness-ledger` `kest verify`. |
| **Interactive chat + PostgreSQL ledger workbench** | [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/) | Live multi-turn chat UI paired with PostgreSQL 17 ledger/taint inspection, OpenRouter + scripted `kest-mock-v1` LLM adapter, untrusted `open-websearch@2.2.0` MCP tool, custom Cedar rules, and companion video guide scripts. |

See the full catalog and run commands in the [Examples Overview](/examples/overview/).
