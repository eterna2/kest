# Kest v2 Examples

Examples are organized into two clear tiers — every directory is wired into Moon CI (`lint`, `format`, `typecheck`, and `test`):

1. **[`snippets/`](snippets/)** — self-contained, single-file (`main.py`) offline scripts isolating one Kest concept or adapter (ideal for reading and copy-pasting).
2. **[`end-to-end/`](end-to-end/)** — full multi-agent / multi-service applications combining charters, subagents, MCP, HTTP egress guards, and audit ledgers.

---

## 1. Concept Snippets (`examples/snippets/`)

| Snippet | Concept Demonstrated | Key APIs & Denial Codes | Run Command |
| :--- | :--- | :--- | :--- |
| [`minimal-quickstart/`](snippets/minimal-quickstart/main.py) | Dev keygen, central `dispatch_tool` choke point (`read_logs` allowed, unlisted `merge_pr`, tainted `grant_iam_role`), offline verify & explain | `from kest import KestRuntime`, `runtime.guard`, `TOOL_UNCLASSIFIED`, `CONFUSED_DEPUTY_BLOCK`, `verify_ledger_files`, `explain_session` | `proto run uv -- run python examples/snippets/minimal-quickstart/main.py` |
| [`cedar-forbid-override/`](snippets/cedar-forbid-override/main.py) | Explicit Cedar `forbid` rule overriding a matching `permit` once `sensitive_data` taint is active | `org:forbid-web-search-after-sensitive`, `CEDAR_DEFAULT_DENY` | `proto run uv -- run python examples/snippets/cedar-forbid-override/main.py` |
| [`two-phase-zone-barrier/`](snippets/two-phase-zone-barrier/main.py) | Geo COI barriers (`US`/`EU`/`CN`/`ROW`), `two_phase` pre-call `/account_id` + post-response `/records/*/account_id` scanning, permanent lock | `coi_groups`, `zone_mode: two_phase`, `CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`, `SESSION_LOCKED` | `proto run uv -- run python examples/snippets/two-phase-zone-barrier/main.py` |
| [`break-glass-approval/`](snippets/break-glass-approval/main.py) | Confused Deputy defense + full approval lifecycle: no receipt, legacy `v1.0` reject, signed single-use `v2.0` allow, replay block | `CONFUSED_DEPUTY_BLOCK`, `APPROVAL_SIGNER_UNTRUSTED`, `APPROVAL_REPLAYED` | `proto run uv -- run python examples/snippets/break-glass-approval/main.py` |
| [`quarantined-subagent-return/`](snippets/quarantined-subagent-return/main.py) | Leaf subagent quarantine (`max_depth: 0`): raw tainted return blocked vs enum-constrained `research_summary_v1` JSON keeping root clean | `handoff_out`, `handoff_in`, `result_return`, `UPWARD_TAINT_REJECTED` | `proto run uv -- run python examples/snippets/quarantined-subagent-return/main.py` |
| [`fastapi-service/`](snippets/fastapi-service/main.py) | FastAPI route protection, cross-service `Kest-Lineage` + `Kest-PoP` verification, opaque `403` error JSON | `KestMiddleware`, `get_current_session`, `compute_http_request_sha256`, `handoff_out` | `proto run uv -- run python examples/snippets/fastapi-service/main.py` |
| [`langgraph-fanout/`](snippets/langgraph-fanout/main.py) | Compiled LangGraph `StateGraph` + `Send()` parallel fan-out, `KestToolNode` isolation, `Lineage.merge` COI conflict lock | `StateGraph`, `Send`, `KestToolNode`, `LineageState`, `Lineage.merge` | `proto run uv -- run python examples/snippets/langgraph-fanout/main.py` |
| [`mcp-server/`](snippets/mcp-server/main.py) | MCP v2 server tool wrapping, fail-closed unbound calls, `KestMcpClient` PoP headers, header/body smuggling block | `wrap_fastmcp_server`, `KestMcpClient`, `verify_mcp_http_request`, `MCP_HEADER_BODY_MISMATCH` | `proto run uv -- run python examples/snippets/mcp-server/main.py` |
| [`shadow-to-enforce-rollout/`](snippets/shadow-to-enforce-rollout/main.py) | Signed shadow mode (`ShadowAllow`), expiry, zero-downtime `reload_bundle`, rollback block, enforced COI lock, key revocation | `BundleRing`, `reload_bundle`, `SHADOW_WINDOW_EXPIRED`, `BUNDLE_ROLLBACK_DETECTED` | `proto run uv -- run python examples/snippets/shadow-to-enforce-rollout/main.py` |
| [`ci-audit-and-policy-check/`](snippets/ci-audit-and-policy-check/main.py) | Real `kest` CLI CI gates: `dev-keygen`, `manifest verify`, `policy check`, `audit static`, `audit runtime` tripwire, `skills install` | `kest policy check`, `kest audit static`, `kest audit runtime`, `kest skills install` | `proto run uv -- run python examples/snippets/ci-audit-and-policy-check/main.py` |
| [`sqlite-ledger-lifecycle/`](snippets/sqlite-ledger-lifecycle/main.py) | Generation rotation, archival + unlink, expired-session sealing, online backup, 14-key `health_status()`, offline OTLP SIEM tailing | `RotationConfig`, `ArchiveSink`, `OtlpHttpJsonLogSink`, `backup_live_state`, `health_status` | `proto run uv -- run python examples/snippets/sqlite-ledger-lifecycle/main.py` |

---

## 2. End-to-End Multi-Agent Applications (`examples/end-to-end/`)

| Application | Walkthrough & Scenarios | Stack & Stores | Run Command |
| :--- | :--- | :--- | :--- |
| [`research-agent/`](end-to-end/research-agent/run_e2e.py) | Enterprise M&A Research Agent (`UJ-RES-09`) — [Blog Walkthrough](https://kest.sh/blog/anatomy-of-a-hardened-research-agent/) | `deepagents.create_deep_agent`, `CompiledSubAgent`, `KestAsyncTransport`, `MCPServer`, `KestMiddleware`, SQLite WAL | `proto run uv -- run python examples/end-to-end/research-agent/run_e2e.py` |
| [`devsecops-agent/`](end-to-end/devsecops-agent/run_e2e.py) | Enterprise DevSecOps On-Call Agent (`UJ-OPS-08`) — [Blog Walkthrough](https://kest.sh/blog/anatomy-of-a-hardened-devsecops-agent/) | LangGraph `StateGraph`, `Lineage.merge`, `MCPServer`, `KestAsyncTransport`, `KestMiddleware`, SQLite WAL | `proto run uv -- run python examples/end-to-end/devsecops-agent/run_e2e.py` |
| [`postgres-workbench/`](end-to-end/postgres-workbench/README.md) | 7-tool, 5-agent `v2.3` golden E2E (all 10 denial codes), both MCP modes (`mcp-ro` zero-DB + `mcp-durable` PG partition), `MCP Logs` tab, Astro workbench & 2-part video studio — [Part 1](https://kest.sh/blog/kest-v2-guide-part-1-manifest-policies-and-tools/) · [Part 2](https://kest.sh/blog/kest-v2-guide-part-2-live-16-turn-demo/) · [v2.3 MCP](https://kest.sh/blog/kest-v2-3-stateless-and-durable-mcp/) | `PostgresCoalescedStore` (Docker PG 17), `StatelessMcpVerifier`, `Kest-Receipt`, `deepagents`, live `open-websearch@2.2.0` MCP, `openrouter/free` / `kest-mock-v1`, Astro + FastAPI | `proto run moon -- run postgres-workbench:serve` |
