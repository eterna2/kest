# Kest

**Give Python AI agents autonomy without unbounded blast radius.**

Kest (`v2.0.0`) is an in-process, fail-closed security kernel and tamper-evident audit SDK for Python AI agents. Wrap your tools, HTTP clients, FastAPI routes, LangGraph/DeepAgents nodes, and FastMCP servers to stop prompt-injection data leaks, block unauthorized privileged actions, isolate competing tenants, and prove every decision in an offline-verifiable audit log — enforced in sub-millisecond pure Rust with zero external proxies and zero LLM-judge calls.

**Official Website, Docs, Examples & Engineering Blog:** [https://kest.sh](https://kest.sh) · [Quickstart](https://kest.sh/guides/getting-started/) · [7 Runnable Examples](https://kest.sh/examples/overview/) · [Engineering Blog](https://kest.sh/blog/)

[![Website - kest.sh](https://img.shields.io/badge/Website-kest.sh-0F766E?logo=astro&logoColor=white)](https://kest.sh)
[![PyPI - kest](https://img.shields.io/pypi/v/kest?label=kest)](https://pypi.org/project/kest/)
[![PyPI - kest-kernel](https://img.shields.io/pypi/v/kest-kernel?label=kest-kernel)](https://pypi.org/project/kest-kernel/)
[![PyPI - kest-runtime](https://img.shields.io/pypi/v/kest-runtime?label=kest-runtime)](https://pypi.org/project/kest-runtime/)
[![PyPI - kest-devtools](https://img.shields.io/pypi/v/kest-devtools?label=kest-devtools)](https://pypi.org/project/kest-devtools/)
[![Python Versions](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-3776AB?logo=python&logoColor=white)](https://pypi.org/project/kest/)
[![License](https://img.shields.io/badge/License-PolyForm%20Shield%201.0.0-4B5563)](LICENSE)

[![CI](https://github.com/eterna2/kest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/ci.yml)
[![Security](https://github.com/eterna2/kest/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/security.yml)
[![BDD Tests](https://img.shields.io/badge/BDD%20Tests-32%20scenarios-16A34A)](tests/bdd/)
[![kest-kernel coverage](https://img.shields.io/badge/kest--kernel%20cov-%E2%89%A590%25%20CI%20gate-16A34A)](.github/workflows/ci.yml)
[![kest-runtime coverage](https://img.shields.io/badge/kest--runtime%20cov-%E2%89%A585%25%20CI%20gate-16A34A)](.github/workflows/ci.yml)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eterna2/kest/badge)](https://scorecard.dev/viewer/?uri=github.com/eterna2/kest)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12453/badge)](https://www.bestpractices.dev/projects/12453)
[![Semgrep SAST](https://img.shields.io/badge/SAST-Semgrep-2DD4BF?logo=semgrep&logoColor=white)](.github/workflows/security.yml)
[![CodeQL](https://img.shields.io/badge/SAST-CodeQL-2563EB?logo=github&logoColor=white)](.github/workflows/security.yml)
[![Supply Chain](https://img.shields.io/badge/Supply%20Chain-cargo--audit%20%7C%20cargo--deny%20%7C%20pip--audit%20%7C%20bun%20audit-0EA5E9)](.github/workflows/security.yml)
[![Gitleaks](https://img.shields.io/badge/Secrets-Gitleaks-F59E0B)](.github/workflows/security.yml)
[![Actions Lint](https://img.shields.io/badge/Workflows-actionlint%20%7C%20zizmor-7C3AED)](.github/workflows/security.yml)
[![Release Provenance](https://img.shields.io/badge/Release-SLSA%20%2B%20PyPI%20OIDC-059669)](.github/workflows/release.yml)
[![Coded with Google Antigravity](https://img.shields.io/badge/Coded%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)](https://antigravity.google/)

- **Official Website, Docs, Examples & Engineering Blog:** [https://kest.sh](https://kest.sh)
- **PyPI Packages (`v2.0.0`, Python 3.11–3.15):** [`kest`](https://pypi.org/project/kest/) · [`kest-kernel`](https://pypi.org/project/kest-kernel/) · [`kest-runtime`](https://pypi.org/project/kest-runtime/) · [`kest-devtools`](https://pypi.org/project/kest-devtools/)
- **Verification & Pre-Release CI/CD Gates:** `32` end-to-end BDD scenarios (`tests/bdd/`), `>= 90%` Rust kernel line coverage gate, `>= 85%` Python runtime coverage gate, OpenSSF Scorecard & Best Practices (`#12453`), `Semgrep`, `CodeQL`, `cargo-audit`, `cargo-deny`, `pip-audit`, `bun audit`, `Gitleaks`, `actionlint`, `zizmor`, and SLSA Build Provenance + PyPI OIDC Trusted Publishing.
- **Coding Agent:** Built and audited with [Google Antigravity](https://antigravity.google/).

> Legacy `v0.3.x` code, docs, and assets remain preserved read-only under [`archived/v0.3/`](archived/v0.3/).

---

## The Problem: What Goes Wrong Without Runtime Security

Once an AI agent can read untrusted external content, query internal systems, delegate to subagents, and invoke APIs or MCP tools, static RBAC and prompt instructions break down:

1. **Indirect Prompt Injection → Data Exfiltration ("Lethal Trifecta")** — An agent reads untrusted external content (emails, web pages, PR comments), accesses confidential internal records, and sends outbound HTTP requests or emails (`LETHAL_TRIFECTA_BLOCK`).
2. **Confused Deputy Privilege Escalation** — A poisoned ticket or PR body tricks a DevSecOps or support agent into calling privileged mutations it holds credentials for, such as `grant_iam_role`, `rotate_prod_secret`, or `merge_pr` (`CONFUSED_DEPUTY_BLOCK`, `MANIFEST_CEILING_EXCEEDED`).
3. **Cross-Tenant / Cross-Client Contamination ("Chinese Wall")** — An agent handling Client A's confidential deal room later reads Client B's room or emits Client A context in a Client B session (`CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`).
4. **Subagent Privilege Laundering & Unprovable Logs** — Delegated subagents exceed parent authority bounds or smuggle raw untrusted text back upward, while mutable application logs leave incident responders unable to prove what was actually permitted and why (`UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`).

---

## Who Should Care?

| Audience | What You Care About | How Kest Helps |
| :--- | :--- | :--- |
| **AI & Backend Engineers** *(Python, LangGraph, DeepAgents, FastAPI, HTTPX, FastMCP)* | Shipping capable tool-calling & multi-agent workflows without fragile regex filters, added proxy hops, or slow LLM-judge latency. | Drop-in guards (`KestRuntime.guard`, `wrap_fastmcp_server`, `KestMiddleware`, `KestAsyncTransport`), sub-ms Rust evaluation, safe **Shadow Mode → Enforce Mode** rollout. |
| **Security, Platform & DevSecOps Teams** | Stopping prompt-injection exfiltration, confused-deputy mutations, SSRF, and cross-tenant leaks — and catching bypassed tools in CI before production. | Signed `AgentManifest` charters (`EdDSA`/`ES256`), non-bypassable Stage 1B invariants, Cedar 4.15 org policies, CI policy regression gates (`kest policy check`), and `kest audit static`/`runtime`. |
| **Compliance, Risk & Incident Response** | Proving after an incident (or audit) exactly what data an agent saw, why a tool call succeeded or failed, and that logs were never edited after the fact. | Tamper-evident SQLite WAL Merkle DAG ledgers (`kest.db`), offline signature & peer-witness verification (`kest verify`), and causal timeline reconstruction (`kest explain`). |

---

## Value Proposition: Why Kest vs. Alternatives?

| Dimension | Prompt Guardrails / LLM Judges | Static IAM / API Gateways | **Kest (`v2.0.0`)** |
| :--- | :--- | :--- | :--- |
| **Determinism** | Probabilistic; can be jailbroken or misled by formatting tricks | Deterministic on per-request identity only | **Deterministic fail-closed Rust kernel** with closed `DenialCode` taxonomy |
| **Session-Aware Taint & Lineage** | Sees individual prompts/outputs; blind to prior tool hops & subagent trees | Stateless across tool calls; allows Lethal Trifecta & Chinese Wall leaks once credentials match | **Tracks full session lineage, taints, COI zones, and parent→child attenuation** |
| **Latency & Infra Overhead** | Hundreds of ms + extra LLM token cost per check | Extra network proxy / sidecar hop to operate & keep in sync | **In-process PyO3 kernel** (`crates/kest-kernel`): **< 1 ms p99**, zero network/filesystem syscalls |
| **Human-Override Safety** | Prompt or UI confirmation can accidentally approve an unsafe chain | Coarse role elevation bypasses workflow invariants | **Stage 1B invariants cannot be overridden** even by signed approval JWS tokens (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| **Audit & Forensics** | Mutable text logs or trace spans with no cryptographic tamper evidence | HTTP access logs without tool/subagent causal lineage | **RFC 8785 JCS + JWS-signed SQLite WAL Merkle DAG** verifiable completely offline (`kest verify`) |
| **Production Rollout Safety** | Binary on/off; noisy false positives break workflows | Hard blocks immediately on misconfigured rules | **Time-bounded Shadow Mode (`shadow_expires_at`) + `kest policy check` golden fixture gates** |

---

## How Kest Works

```text
  Signed manifest.jws + policy.jws (EdDSA / ES256) + trust_bundle.json
                                     │
                                     ▼
                         ┌───────────────────────┐
                         │      KestRuntime      │  (packages/kest-runtime)
                         │  Coalesced SQLite WAL │  FastAPI / HTTPX /
                         │  Lineage & Permits    │  LangGraph / MCP v2
                         └───────────┬───────────┘
                                     │  PyO3 abi3-py311 FFI (zero-I/O, sub-ms)
                                     ▼
                         ┌───────────────────────────┐
                         │        kest-kernel        │  (crates/kest-kernel)
                         │ Stage 1A: Crypto/Protocol │
                         │ Stage 1B: Hard Invariants │
                         │ Stage 2: Org Cedar 4.15   │
                         │ RFC 8785 + Merkle DAG     │
                         └───────────────────────────┘
                                     │
                                     ▼
                   Tamper-Evident SQLite WAL Ledger (`kest.db`)
                     └── kest verify / kest explain / kest audit
```

### Core Guarantees

1. **Signed Agent Manifests & Proof-of-Possession (`EdDSA` / `ES256`)** — Every agent ID, tool classification, egress/mutation ceiling, COI group, quarantine schema, and subagent depth limit is declared in a signed manifest (`manifest.jws`) verified against a pinned `TrustBundle` (`trust_bundle.json`) with epoch rollback protection (`BUNDLE_ROLLBACK_DETECTED`) and revocation epochs.
2. **Three-Stage Fail-Closed Kernel (`crates/kest-kernel`)**:
   - **Stage 1A (Protocol & Crypto Gate)** — Verifies JCS canonical payloads, `EdDSA`/`ES256` signatures, `±60s` clock skew, expiry, epoch/token anti-rollback, single-use approvals, and closed `QuarantineSchema` subsets.
   - **Stage 1B (Hard Non-Bypassable Invariants)** — Kernel-enforced invariants evaluated on every call in fixed precedence **before** Cedar (even human approval JWS tokens cannot override Stage 1B via `APPROVAL_CANNOT_OVERRIDE_INVARIANT`):
     - **Lethal Trifecta Guard (`LETHAL_TRIFECTA_BLOCK`)** — Blocks any session mixing untrusted external input, sensitive data, and external egress.
     - **Confused Deputy Guard (`CONFUSED_DEPUTY_BLOCK`)** — Prevents untrusted session provenance from triggering privileged mutations (`mutation_class == "privileged_mutation"`).
     - **Chinese Wall (`CHINESE_WALL_CONFLICT`)** — Locks mutually exclusive tenant/client zones (`coi_groups`) across the entire session lineage and post-response payloads (`POST_RESPONSE_ZONE_VIOLATION`).
     - **Subagent Quarantine & Attenuation (`UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`, `MANIFEST_CEILING_EXCEEDED`)** — Enforces strictly narrowed child bounds and schema-validated quarantined returns (`result_return`).
   - **Stage 2 (Org Cedar 4.15)** — Declarative org `permit`/`forbid` rules over principals (`Kest::Agent::"..."`), actions (`ToolCall`, `HandoffOut`), resources (`Kest::Tool::"..."`, `Kest::Agent::"..."`), and live session lineage context.
3. **Pure-Rust, Zero-I/O Kernel** — Pure data transformation and crypto verification exposed via PyO3 `abi3-py311` (`crates/kest-py`), guaranteeing sub-millisecond evaluation SLOs with zero network or filesystem syscalls inside `kest-kernel`.
4. **Tamper-Evident SQLite WAL Merkle DAG Ledger** — Every decision and subagent handoff is canonicalized with RFC 8785 JCS (`canonicalize_jcs`), JWS-signed, and hash-chained for offline single-ledger and peer-witness verification (`kest verify`).

---

## Quickstart

### 1. Install Kest

```bash
# Runtime + CLI + agent skills (recommended for local dev)
uv add "kest[cli]"

# With FastMCP / MCP v2 support (+ CLI)
uv add "kest[mcp,cli]"

# Lean production runtime only (zero CLI/dev dependencies)
pip install kest
```

### 2. Declare Your Agent Manifest & Cedar Policy, Then Sign Them

Every tool and agent is explicitly classified in `manifest.json`, paired with Cedar 4.15 authorization rules in `policy.cedar`:

`policy-bundle/manifest.json`:

```json
{
  "schema_version": "2.0",
  "bundle_epoch": 1,
  "revocation_epoch": 1,
  "exp": 2000000000,
  "coi_groups": {},
  "quarantine_schemas": {},
  "tool_registry": {
    "read_logs": {
      "sensitivity": "internal",
      "adds_taints": [],
      "egress_class": "none",
      "mutation_class": "none",
      "zone_mode": { "kind": "none" }
    },
    "read_external_pr": {
      "sensitivity": "public",
      "adds_taints": ["untrusted_input"],
      "egress_class": "none",
      "mutation_class": "none",
      "zone_mode": { "kind": "none" }
    },
    "grant_iam_role": {
      "sensitivity": "internal",
      "adds_taints": [],
      "egress_class": "none",
      "mutation_class": "privileged_mutation",
      "zone_mode": { "kind": "none" }
    },
    "http_get": {
      "sensitivity": "public",
      "adds_taints": ["untrusted_input"],
      "egress_class": "implicit_egress",
      "mutation_class": "none",
      "allow_private_egress": false,
      "max_response_bytes": 4096,
      "zone_mode": { "kind": "none" }
    }
  },
  "agents": {
    "secops-triage": {
      "identities": [],
      "enforcement_mode": "enforce",
      "shadow_expires_at": null,
      "allowed_tools": ["read_logs", "read_external_pr", "grant_iam_role", "http_get"],
      "allowed_zones": [],
      "allowed_egress_classes": ["none", "implicit_egress"],
      "allowed_mutation_classes": ["none", "privileged_mutation"],
      "allowed_quarantine_schemas": [],
      "require_quarantined_return": false,
      "allow_ephemeral_children": false,
      "max_depth": 1
    }
  }
}
```

`policy-bundle/policy.cedar`:

```cedar
@id("org:allow-safe-reads-and-internal")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:allow-clean-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.mutation_class == "privileged_mutation" &&
  !context.session.taints.contains("untrusted_input")
};
```

Generate local `EdDSA` development keys, `trust_bundle.json`, and signed `manifest.jws` + `policy.jws`, then verify the signed bundle offline:

```bash
kest dev-keygen --out .kest-dev --bundle-id dev-local --sign-dir ./policy-bundle
kest manifest verify \
  --manifest .kest-dev/manifest.jws \
  --policy .kest-dev/policy.jws \
  --trust-bundle .kest-dev/trust_bundle.json \
  --json
```

### 3. Guard Any Python Tool (`KestRuntime.guard`)

```python
from pathlib import Path
from kest import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)

store = SqliteCoalescedStore(Path("kest.db"), synchronous="FULL")
await store.initialize()

runtime = KestRuntime.from_bundle(
    Path(".kest-dev/trust_bundle.json").read_text(encoding="utf-8"),
    Path(".kest-dev/manifest.jws").read_text(encoding="utf-8"),
    Path(".kest-dev/policy.jws").read_text(encoding="utf-8"),
    agent_id="secops-triage",
    workload_signer=SignerConfig(
        kid="workload-dev-1",
        alg="EdDSA",
        private_pkcs8_pem=Path(".kest-dev/workload_priv.pem").read_text(encoding="utf-8"),
    ),
    ledger_signer=SignerConfig(
        kid="ledger-dev-1",
        alg="EdDSA",
        private_pkcs8_pem=Path(".kest-dev/ledger_verifier_priv.pem").read_text(encoding="utf-8"),
        issuer_id="kest-dev-local",
    ),
    coordinator=CoalescedCommitCoordinator(store),
)

session = runtime.new_session("sess-001")
async with runtime.guard(session, "read_logs", {"service": "billing-api"}) as permit:
    # Tool executes only while an active ExecutionPermit is issued and bound
    result = b'{"status":"ok"}'
    await permit.inspect_response(result)
```

### 4. Use Kest with DeepAgents (`create_deep_agent` + Quarantined Subagents)

Bind the active `KestSession` in a `ContextVar`, wrap each `StructuredTool` with `runtime.guard(...)` returning `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`) on denial, and isolate untrusted work inside a quarantined `CompiledSubAgent` validated via `handoff_out` → `handoff_in` → `result_return`:

```python
import contextvars
import json
from contextvars import ContextVar
from deepagents import CompiledSubAgent, create_deep_agent
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import StructuredTool
import kest_kernel
from kest_runtime import KestDeniedError, KestRuntime, KestSession

session_var: ContextVar[KestSession | None] = ContextVar("kest_session", default=None)
child_session_var: ContextVar[KestSession | None] = ContextVar("kest_child_session", default=None)

async def read_client_a_memo(doc: str = "helios-brief") -> str:
    session = session_var.get()
    if session is None:
        return "CAPABILITY_UNAVAILABLE"
    try:
        async with runtime.guard(session, "read_client_a_memo", {"doc": doc}):
            return load_memo(doc)
    except KestDeniedError as exc:
        return exc.llm_message

async def _run_quarantined_filing_subagent(state: dict) -> dict:
    parent_sess = session_var.get()
    lineage = await runtime.handoff_out(
        parent_sess, child_scope_id="child-filing-reader", subject_agent_id="filing-reader"
    )
    mcp_sha = kest_kernel.compute_mcp_request_sha256(
        "tools/call", "read_external_filing", '{"ticker":"ACME"}'
    )
    pop = await runtime.identity_verifier.sign_pop(
        "research-lead", "filing-reader", runtime.ring.current.manifest_digest, mcp_sha, clock()
    )
    child_sess = await child_runtime.handoff_in(
        target_aud="filing-reader", request_sha256=mcp_sha, lineage_jws=lineage, pop_jws=pop
    )

    tok = child_session_var.set(child_sess)
    try:
        child_out = await filing_reader_graph.ainvoke({"messages": list(state.get("messages", []))})
    finally:
        child_session_var.reset(tok)

    summary = dict(json.loads(str(child_out["messages"][-1].content)))
    # Strictly validates returned payload against quarantine schema `filing_summary_v1`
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

See the full runnable implementation in [`examples/research-agent/app.py`](examples/research-agent/app.py) and the step-by-step [DeepAgents Engineering Blog walkthrough](https://kest.sh/blog/anatomy-of-a-hardened-research-agent/).

### 5. Use Kest with FastMCP / MCP v2 (`wrap_fastmcp_server` + `KestMcpClient`)

Wrap any FastMCP / `MCPServer` instance in-process so every `tools/call` fails closed unless an active `KestSession` is bound, and propagate signed `Kest-Lineage` + `Kest-PoP` + SHA-256-bound `Mcp-*` headers across Streamable HTTP hops:

```python
import json
from contextvars import ContextVar
from mcp.server.mcpserver import MCPServer
from kest_runtime import KestSession
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request, wrap_fastmcp_server

session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
mcp_server = MCPServer("kest-demo-mcp")

@mcp_server.tool(name="read_logs")
async def mcp_read_logs(service: str = "prod-api") -> str:
    return json.dumps({"service": service, "status": "healthy"})

# Fail closed when unbound; automatically run under runtime.guard() when bound
wrap_fastmcp_server(mcp_server, runtime, session_getter=session_var.get)

session = runtime.new_session("sess-mcp-001")
tok = session_var.set(session)
try:
    result = await mcp_server.call_tool("read_logs", {"service": "prod-api"})
finally:
    session_var.reset(tok)

# Propagate cryptographically bound headers across Streamable HTTP to downstream MCP servers
mcp_client = KestMcpClient(runtime, target_aud="secops-deployer")
call_args = {"service": "prod-api"}
headers = await mcp_client.prepare_call_headers(
    session,
    child_scope_id="mcp-hop",
    subject_agent_id="secops-deployer",
    method="tools/call",
    target="read_logs",
    params={"name": "read_logs", "arguments": call_args},
)
# Downstream server verifies Kest-Lineage, Kest-PoP, and body digest (rejects header/body smuggling)
method, target, parsed_args, kest_hdrs = verify_mcp_http_request(headers=headers, body_bytes=body_bytes)
```

See the full runnable script in [`examples/mcp-server/main.py`](examples/mcp-server/main.py).

### 6. Verify Ledgers, Audit Apps & Use Framework Adapters (`kest-devtools`)

```bash
# Compare base vs candidate policy/manifest bundles against golden security fixtures in CI
kest policy check --base ./base --candidate ./candidate --fixtures ./fixtures.json --trust-bundle .kest-dev/trust_bundle.json --json

# Verify ledger JWS signatures, per-session Merkle DAGs, and optional peer witness ledgers offline
kest verify --ledger kest.db --trust-bundle .kest-dev/trust_bundle.json --json

# Explain allow/deny decisions and causal lineage for a session
kest explain --ledger kest.db --session-id sess-001 --trust-bundle .kest-dev/trust_bundle.json --json

# Audit an application statically (unwrapped tools / banned raw egress) and dynamically with pytest tripwire
kest audit static --target examples/devsecops-agent --manifest .kest-dev/manifest.jws --policy .kest-dev/policy.jws --trust-bundle .kest-dev/trust_bundle.json --json
kest audit runtime tests/bdd/test_uj_dev_m1.py -v
```

**Built-in Framework Adapters (`kest_runtime.adapters.*`):**
- **FastAPI / ASGI** (`kest_runtime.adapters.fastapi`): `KestMiddleware`, `get_current_session`
- **HTTPX** (`kest_runtime.adapters.httpx_transport`): `KestAsyncTransport`, `create_kest_async_client` (pinned DNS resolution + private/metadata IP SSRF & `302` redirect blocking)
- **LangGraph** (`kest_runtime.adapters.langgraph`): `KestToolNode`, `LineageState`, `Lineage.merge`
- **MCP v2** (`kest_runtime.adapters.mcp_v2`): `wrap_fastmcp_server`, `KestMcpClient`, `verify_mcp_http_request`

---

## Real-World Examples & Engineering Walkthroughs

- **DevSecOps On-Call Agent** ([Blog Walkthrough](https://kest.sh/blog/anatomy-of-a-hardened-devsecops-agent/) · [`examples/devsecops-agent/`](examples/devsecops-agent/)) — Incident-response agent triaging PagerDuty alerts, poisoned external PR comments, SSRF attempts, and human-approved `restart_service` vs. Stage 1B Confused Deputy blocks.
- **Equity Research Multi-Agent (`DeepAgents`)** ([Blog Walkthrough](https://kest.sh/blog/anatomy-of-a-hardened-research-agent/) · [`examples/research-agent/`](examples/research-agent/)) — Quarantined `filing-reader` subagent, `Lethal Trifecta` exfiltration blocks, and `Chinese Wall` isolation between Client A and Client B deal memos.
- **5 Focused Integration Demos** ([All Examples on kest.sh](https://kest.sh/examples/overview/) · [`examples/`](examples/)): `minimal-quickstart`, `fastapi-service`, `langgraph-fanout`, `mcp-server`, and `shadow-to-enforce-rollout`.

---

## Packages & When to Use Them

Kest publishes **4 separate Python distributions** so production services stay lightweight (`crates/kest-kernel` and `packages/kest-runtime` never pull CLI or testing libraries) while developer machines and CI pipelines get full offline auditing tooling:

| Package | Install Command | Contents & Entry Point | When to Use It |
| :--- | :--- | :--- | :--- |
| **`kest`** *(recommended)* | `pip install kest` / `uv add kest` | Meta-package pulling `kest-runtime` (`kest-kernel` included) with zero CLI/dev deps; re-exports `from kest import KestRuntime` | **Default entry point for Python apps.** Use bare `kest` in production containers, or opt into extras below. |
| **`kest-runtime`** | `pip install kest-runtime` | Production backend SDK (`KestRuntime`, `SqliteCoalescedStore`, `KestDeniedError`, `kest_runtime.adapters.*`) with zero CLI/dev deps | **Strict minimal production services** that want explicit runtime package naming without meta-package indirection. |
| **`kest-devtools`** | `pip install kest-devtools` *(or `pip install "kest[cli]"`) * | Developer CLI (`kest verify`, `explain`, `manifest`, `policy check`, `audit static`, `audit runtime`, `dev-keygen`, `skills install`) + 3 bundled customer skills | **Developer workstations, security/oncall triage, and CI pipelines.** Keep out of production runtime images. |
| **`kest-kernel`** | `pip install kest-kernel` *(pulled automatically)* | Compiled pure-data Rust/PyO3 `abi3-py311` wheel (`CompiledBundle`, `DenialCode`, JCS/Ed25519/ES256, Cedar 4.15, Merkle verifier) with zero I/O | **Custom low-level runtimes only** — pulled automatically by `kest` and `kest-runtime`. |

**Optional Extras on `kest`:**
- `pip install "kest[fastapi]"`, `"kest[mcp]"`, `"kest[langgraph]"` — framework boundary adapters (pull `kest-runtime[fastapi|mcp|langgraph]`).
- `pip install "kest[cli]"` (alias `"kest[devtools]"`) — adds `kest-devtools` CLI and bundled agent skills.
- `pip install "kest[all]"` — full stack (runtime + all framework adapters + CLI).

> Framework adapters always import from `kest_runtime.adapters.*` (e.g., `from kest_runtime.adapters.fastapi import KestMiddleware`); top-level runtime types re-export from both `kest` and `kest_runtime`.

---

## Bundled Agent Skills (`packages/kest-devtools/skills/`)

`kest-devtools` bundles three portable customer skills inside the wheel (`kest_devtools/_bundled_skills`), installable with `kest skills install --harness <antigravity|claude|cursor|codex> --dest <DIR>`:

- **`kest-ledger-analyze`** — Inspect `kest.db` ledgers, run `kest verify`, reconstruct session causal summaries (`kest explain`), and trace cross-hop violations.
- **`kest-policy-draft`** — Author least-privilege Cedar 4.15 policies and manifest zones/quarantine schemas, and test regressions with `kest policy check`.
- **`kest-app-integrate`** — Wire FastAPI, HTTPX, LangGraph, or FastMCP / MCP v2 applications with `KestRuntime`, and verify zero bypasses via `kest audit static` & `kest audit runtime`.

---

## Monorepo Layout

| Path | Role |
| :--- | :--- |
| [`crates/kest-kernel/`](crates/kest-kernel/) | Pure-data Rust kernel: Cedar 4.15 evaluator, Stage 1B invariants, Ed25519/ES256 crypto, RFC 8785 canonicalizer, Merkle DAG verifier (`>= 90%` coverage). |
| [`crates/kest-py/`](crates/kest-py/) | PyO3 `abi3-py311` native Python bindings (`kest-kernel` wheel) with GIL release. |
| [`packages/kest/`](packages/kest/) | Top-level PyPI meta-package (`pip install kest` / `kest[cli]`, re-exporting `kest_runtime`). |
| [`packages/kest-runtime/`](packages/kest-runtime/) | Pure Python SDK (`KestRuntime`, `SqliteCoalescedStore`, `ExecutionPermit`, `KestDeniedError`), and adapters for `FastAPI`, `HTTPX`, `LangGraph`, `MCP v2`. |
| [`packages/kest-devtools/`](packages/kest-devtools/) | `kest` developer CLI, offline verifier/explainer, static & runtime app auditors, and 3 bundled customer skills. |
| [`examples/`](examples/) | 7 runnable offline scenarios: 5 focused `main.py` demos (`minimal-quickstart`, `fastapi-service`, `langgraph-fanout`, `mcp-server`, `shadow-to-enforce-rollout`) and 2 E2E suites ([`research-agent`](examples/research-agent/), [`devsecops-agent`](examples/devsecops-agent/)). |
| [`tests/bdd/`](tests/bdd/) | 32 Outside-In BDD scenarios covering `UJ-DEV`, `UJ-SEC`, `UJ-RES`, `UJ-OPS`, `UJ-AUD`, and Milestone-2 skills (`UJ-M2`). |
| [`website/`](website/) | Astro + Starlight documentation portal, API reference, and Engineering Blog targeting [`https://kest.sh`](https://kest.sh). |
| [`archived/v0.3/`](archived/v0.3/) | Read-only archive of legacy Kest `v0.3.x`. |

---

## Developing Locally (Monorepo)

Kest pins its entire toolchain (`rust`, `python`, `uv`, `node`, `bun`, `moon`) via [proto](https://moonrepo.dev/proto) in `.prototools`:

```bash
# Install pinned toolchain and run full CI verification locally
proto install --yes
proto run moon -- ci

# Run the 32 Outside-In BDD scenarios directly
proto run uv -- run pytest tests/bdd -v

# Run all 7 offline example suites
proto run uv -- run python examples/minimal-quickstart/main.py
proto run uv -- run python examples/fastapi-service/main.py
proto run uv -- run python examples/langgraph-fanout/main.py
proto run uv -- run python examples/mcp-server/main.py
proto run uv -- run python examples/shadow-to-enforce-rollout/main.py
proto run uv -- run python examples/research-agent/run_e2e.py
proto run uv -- run python examples/devsecops-agent/run_e2e.py
```

---

## Documentation & Community

- Portal, Guides, Examples & Engineering Blog: <https://kest.sh> (source in [`website/`](website/))
- Architecture Specification: [`docs/designs/kest-v2-architecture.md`](docs/designs/kest-v2-architecture.md)
- Enterprise User Journeys: [`docs/designs/kest-v2-user-journeys.md`](docs/designs/kest-v2-user-journeys.md)
- Contributing Guide: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Security Policy: [`SECURITY.md`](SECURITY.md)
- Release History: [`CHANGELOG.md`](CHANGELOG.md)
