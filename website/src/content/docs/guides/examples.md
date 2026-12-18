---
title: Examples Guide
description: Browse focused single-topic examples and full-stack enterprise E2E suites synced directly from the repository examples/ directory.
---

All runnable examples live under [`examples/`](https://github.com/eterna2/kest/tree/main/examples/) and are synced verbatim into the interactive documentation on `kest.sh`. Every example runs completely offline against real `kest-kernel` bindings and is validated on every PR and release.

## Focused Examples

- [Minimal Quickstart](/examples/minimal-quickstart/) — Key generation, `KestRuntime.from_bundle`, `runtime.guard`, `TOOL_UNCLASSIFIED`, offline ledger `verify_ledger_files`.
- [FastAPI Service & PoP Handoff](/examples/fastapi-service/) — `KestMiddleware`, `get_current_session()`, `Kest-Lineage` + `Kest-PoP` verification, HTTP `403 CAPABILITY_UNAVAILABLE`.
- [LangGraph Parallel Fan-Out](/examples/langgraph-fanout/) — `KestToolNode` parallel execution and `Lineage.merge` COI locking across `Send()` branches.
- [MCP v2 Server & Client Proofs](/examples/mcp-server/) — `wrap_fastmcp_server`, `KestMcpClient`, and `MCP_HEADER_BODY_MISMATCH` smuggling prevention.
- [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/) — `ShadowAllow`, `SHADOW_WINDOW_EXPIRED`, `reload_bundle`, rollback checks, and key revocation.

## Full-Stack Enterprise E2E Suites

- [Enterprise Research Agent (E2E)](/examples/research-agent/) — Multi-agent M&A diligence enforcing Chinese Wall locks, two-phase CRM scanning, Lethal Trifecta blocking, and quarantined subagent returns.
- [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) — Incident triage defending against Confused Deputy, HTTP `302` SSRF redirects, MCP smuggling, and approval replay.

See the full table and run commands in the [Examples Overview](/examples/overview/).
