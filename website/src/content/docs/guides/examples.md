---
title: End-to-End Examples
description: Browse all 9 runnable offline examples synced verbatim from examples/ — from a realistic central tool dispatcher to CI gates, SQLite ledger lifecycle operations, and full enterprise multi-agent E2E suites.
---

All **9 runnable examples** live under [`examples/`](https://github.com/eterna2/kest/tree/main/examples/) and are synced verbatim into `kest.sh`. Every example runs completely offline against real `kest-kernel` bindings and is gated in CI (`ruff check`, `ruff format --check`, `mypy --strict`, and `python main.py`/`run_e2e.py`).

## Pick an Example by Developer Goal

| Developer Goal | Example | What You'll See |
| :--- | :--- | :--- |
| **Guard my first Python agent** | [Minimal Quickstart](/examples/minimal-quickstart/) | Top-level `from kest import ...`, realistic `TOOLS` + `dispatch_tool` choke point (`read_logs` allowed, `merge_pr` blocked with `TOOL_UNCLASSIFIED`, `read_external_pr` → `grant_iam_role` blocked with `CONFUSED_DEPUTY_BLOCK`), offline `verify_ledger_files` and `explain_session`. |
| **Protect a FastAPI microservice** | [FastAPI Service & PoP Handoff](/examples/fastapi-service/) | `KestMiddleware`, `get_current_session()`, `Kest-Lineage` + `Kest-PoP` verification, and opaque HTTP `403 CAPABILITY_UNAVAILABLE` JSON. |
| **Run parallel LangGraph branches** | [LangGraph Parallel Fan-Out](/examples/langgraph-fanout/) | Real compiled `StateGraph` + `Send()` fan-out, `KestToolNode` per-branch denial isolation (`return_exceptions=True`), and `Annotated[LineageState, Lineage.merge]` locking conflicting COI branches. |
| **Lock down a FastMCP server** | [MCP v2 Server & Client Proofs](/examples/mcp-server/) | `wrap_fastmcp_server`, unbound fail-closed rejection, `KestMcpClient` PoP headers, and `MCP_HEADER_BODY_MISMATCH` smuggling block. |
| **Roll out policies zero-downtime** | [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/) | `ShadowAllow`, `SHADOW_WINDOW_EXPIRED`, live `reload_bundle`, `BUNDLE_ROLLBACK_DETECTED`, enforced `CHINESE_WALL_CONFLICT`, `revocation_epoch` grace-slot clearing, and `explain_session`. |
| **Wire CI security & policy gates** | [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/) | Real `kest` CLI runs: `dev-keygen`, `manifest verify`, `policy check` regression/widening detection, `audit static` bypass scan, `audit runtime` pytest tripwire, and `skills install`. |
| **Full multi-agent research desk (DeepAgents)** | [Enterprise Research Agent (E2E)](/examples/research-agent/) | `deepagents.create_deep_agent` + quarantined `CompiledSubAgent` (`UJ-RES-09`): Turn-1 tool freeze, Lethal Trifecta, two-phase CRM scanning (`POST_RESPONSE_ZONE_VIOLATION` + `SESSION_LOCKED`), `UPWARD_TAINT_REJECTED`, `KestMiddleware` writer handoff. |
| **Full incident-triage agent (LangGraph + MCP)** | [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) | Compiled LangGraph `StateGraph` + wrapped `MCPServer` (`UJ-OPS-08`): Confused Deputy, single-use `approval_jws` + replay/tamper checks, HTTP `302`/IMDS SSRF blocks, MCP smuggling, and bidirectional `--witness-ledger` `kest verify`. |
| **Operate rotated SQLite ledgers & SIEM tailing** | [SQLite Ledger Lifecycle & SIEM](/examples/sqlite-ledger-lifecycle/) | `RotationConfig` generation rotation, verified `ArchiveSink` + local unlink, `SESSION_LOCKED` TTL sealing, online `backup_live_state()`, 14-key `health_status()`, offline `OtlpHttpJsonLogSink` (`httpx.MockTransport`), deleted-prefix detection, `--allow-archived-prefix`, and cross-generation `explain_session`. |

See the full catalog and run commands in the [Examples Overview](/examples/overview/).
