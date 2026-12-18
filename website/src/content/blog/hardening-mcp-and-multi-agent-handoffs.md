---
title: "Hardening MCP Servers and Multi-Agent Handoffs Against OWASP Agentic Risks"
description: "Mapping OWASP Agentic Top 10 (ASI01–ASI04), MCP03 Tool Poisoning, SPIFFE workload identity, and RFC 9449 DPoP concepts to Kest's signed manifests, PoP headers, and MCP v2 guards."
pubDate: 2026-12-17
author: "Kest Security Team"
tags: ["mcp", "owasp", "zero-trust", "pop"]
readingTime: "9 min read"
cliDemoTab: "audit"
---

<div class="takeaways">
  <p class="takeaways-title">Key Engineering Takeaways (TL;DR)</p>
  <ul>
    <li><strong>Composability expands the blast radius:</strong> Plugging unauthenticated MCP servers into one workspace routinely mixes untrusted inputs, secrets, and external actions without a shared security boundary.</li>
    <li><strong>Standards alignment:</strong> Kest maps <strong>OWASP Agentic Top 10 (<code>ASI01</code>–<code>ASI04</code>)</strong> and <strong>MCP03 Tool Poisoning</strong> directly onto verifiable runtime gates, bridging cloud-native <strong>SPIFFE</strong> identity and <strong>RFC 9449 DPoP</strong> patterns to multi-agent hops.</li>
    <li><strong>Every transport guarded:</strong> <code>wrap_fastmcp_server</code> hooks both <code>tools/call</code> and <code>resources/read</code>, <code>create_kest_async_client</code> blocks 302 SSRF redirects, and <code>kest audit static</code> fails CI if any tool wrapper is missing.</li>
  </ul>
</div>

The **Model Context Protocol (MCP)** turned tool integration from custom boilerplate into plug-and-play composition. Within minutes, a developer can connect local filesystems, CRM connectors, GitHub MCP servers, and HTTP clients into a single agent loop.

That composability creates an urgent systems failure mode: when private data servers, external fetchers, and mutating endpoints talk over plain bearer tokens or local stdio/HTTP bridges, a compromised downstream tool or spoofed subagent call can hijack the entire session without ever violating transport authentication.

## Mapping OWASP Agentic &amp; MCP Top 10 Risks to Runtime Controls

Both the [OWASP](https://owasp.org/) **Top 10 for Agentic Applications (2026)** and the companion **OWASP MCP Top 10** formalize the attack patterns seen across production MCP deployments:

| OWASP Category | Real-World Failure Mode | Deterministic Control in Kest |
| --- | --- | --- |
| **ASI01 · Agent Goal Hijack** | Indirect prompt injection in fetched issues/files steers subsequent tool chains | Dynamic session tainting (`untrusted_input`) triggers Stage 1B `LETHAL_TRIFECTA_BLOCK` &amp; `CONFUSED_DEPUTY_BLOCK` |
| **ASI02 · Tool Misuse &amp; Exploitation** | Agent invokes undeclared tools or abuses egress/write capabilities | Closed tool registry enforcement (`TOOL_UNCLASSIFIED`) + Cedar `4.15` constraints (`egress_class`, `mutation_class`) |
| **ASI03 · Identity &amp; Privilege Abuse** | Subagent or downstream service replays broad credentials as a Confused Deputy | Signed `AgentManifest` charters (`EdDSA`/`ES256`), monotonic child limits (`MANIFEST_CEILING_EXCEEDED`), and `Kest-PoP` |
| **ASI04 · Agentic Supply Chain** | Unregistered child agents or unwrapped tool handlers ship to production | Charter registration gate (`SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`) + `kest audit static` &amp; `kest audit runtime` |
| **MCP03 · Tool Poisoning** | Malicious MCP tool/resource payloads inject hidden commands across service boundaries | `verify_mcp_http_request` checks `Mcp-Method`/`Mcp-Name` header-body parity, while `wrap_fastmcp_server` &amp; `KestMcpClient` verify `Kest-Lineage` + `Kest-PoP` |

<figure class="bbg-diagram" data-bbg-diagram data-steps="4" data-active-step="1" data-paused="false" data-caption-1="Step 1/4: Parent orchestrator evaluates HandoffOut under its signed AgentManifest (max_depth: 2), stamping Kest-Lineage and signing a per-request Kest-PoP proof." data-caption-2="Step 2/4: Caller (KestMcpClient) invokes wrap_fastmcp_server—covering both tools/call and resources/read. Stage 1A verifies EdDSA/ES256, ±60s skew, and epoch rollback." data-caption-3="Step 3/4: Child handoff enforces monotonic attenuation (remaining_depth: 1). Attempts to widen tools, zones, or depth fail closed with MANIFEST_CEILING_EXCEEDED or SUBAGENT_UNCHARTERED." data-caption-4="Step 4/4: Downstream HTTP egress uses create_kest_async_client (IP-pinned against 302 SSRF redirects), and parallel branches rejoin safely through Lineage.merge.">
  <div class="bbg-bar">
    <span class="bbg-label">FIG 01 · Zero-Trust Multi-Hop Agent Handoff</span>
    <div class="bbg-controls">
      <div class="bbg-steps" role="group" aria-label="Diagram steps">
        <button type="button" class="bbg-step-btn" data-step-btn="1" aria-current="step">1</button>
        <button type="button" class="bbg-step-btn" data-step-btn="2">2</button>
        <button type="button" class="bbg-step-btn" data-step-btn="3">3</button>
        <button type="button" class="bbg-step-btn" data-step-btn="4">4</button>
      </div>
      <button type="button" class="bbg-play-btn" data-play-btn>Pause</button>
    </div>
  </div>
  <div class="bbg-canvas">
    <svg viewBox="0 0 840 315" role="img" aria-label="Four-step zero-trust cross-hop handoff across signed AgentManifests, Kest-PoP headers, FastMCP server wrapper, and SSRF-pinned HTTPX egress">
      <defs>
        <marker id="arr3-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
        </marker>
        <marker id="arr3-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--accent-teal)" />
        </marker>
      </defs>
      <g data-step-group="1">
        <rect x="20" y="28" width="178" height="100" rx="10" fill="var(--bg-elevated)" stroke="var(--primary)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="34" y="51" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">01 · ORCHESTRATOR</text>
        <text x="34" y="73" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">research-lead</text>
        <text x="34" y="94" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">HandoffOut · depth=2</text>
        <text x="34" y="113" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">Signs Kest-Lineage+PoP</text>
        <rect x="20" y="176" width="252" height="108" rx="10" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.6" />
        <text x="34" y="200" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">STAGE 1A CRYPTO GATE</text>
        <text x="34" y="223" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">EdDSA / ES256 TrustBundle</text>
        <text x="34" y="244" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">±60s skew · exp · epoch</text>
        <text x="34" y="264" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">Blocks replayed/forged hops</text>
        <line x1="109" y1="128" x2="109" y2="172" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
      </g>
      <g data-step-group="2">
        <line x1="198" y1="78" x2="228" y2="78" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
        <rect x="232" y="28" width="194" height="100" rx="10" fill="var(--teal-soft)" stroke="var(--accent-teal)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="246" y="51" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02 · MCP v2 TRANSPORT</text>
        <text x="246" y="73" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">wrap_fastmcp_server</text>
        <text x="246" y="94" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">call_tool + read_resource</text>
        <text x="246" y="113" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="10">verify_mcp_http_request</text>
        <line x1="329" y1="128" x2="200" y2="172" stroke="var(--accent-teal)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr3-teal)" />
      </g>
      <g data-step-group="3">
        <line x1="426" y1="78" x2="456" y2="78" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
        <rect x="460" y="28" width="178" height="100" rx="10" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="474" y="51" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">03 · ATTENUATION</text>
        <text x="474" y="73" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">Child Charter (HandoffIn)</text>
        <text x="474" y="94" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">remaining_depth = 1</text>
        <text x="474" y="113" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="10">Bounds shrink strictly</text>
        <rect x="292" y="176" width="256" height="108" rx="10" fill="var(--danger-soft)" stroke="var(--danger-ink)" stroke-width="1.6" />
        <text x="306" y="200" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">CHARTER CEILING DENIALS</text>
        <text x="306" y="223" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">MANIFEST_CEILING_EXCEEDED</text>
        <text x="306" y="243" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">SUBAGENT_UNCHARTERED</text>
        <text x="306" y="263" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">MAX_DEPTH_EXCEEDED</text>
        <line x1="549" y1="128" x2="450" y2="172" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
      </g>
      <g data-step-group="4">
        <line x1="638" y1="78" x2="668" y2="78" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
        <rect x="672" y="28" width="148" height="100" rx="10" fill="var(--pass-soft)" stroke="var(--pass-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="686" y="51" fill="var(--pass-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04 · SAFE RETURN</text>
        <text x="686" y="73" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">Lineage.merge</text>
        <text x="686" y="94" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">Conservative taint</text>
        <text x="686" y="113" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">union across fan-out</text>
        <rect x="568" y="176" width="252" height="108" rx="10" fill="var(--bg-subtle)" stroke="var(--pass-ink)" stroke-width="1.6" />
        <text x="582" y="200" fill="var(--pass-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">EGRESS &amp; CI TRIPWIRE</text>
        <text x="582" y="223" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">create_kest_async_client</text>
        <text x="582" y="243" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">Blocks 302 -&gt; 169.254.169.254</text>
        <text x="582" y="263" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">kest audit static / runtime</text>
        <line x1="746" y1="128" x2="720" y2="172" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr3-neutral)" />
      </g>
    </svg>
  </div>
  <figcaption class="bbg-caption">
    <span class="bbg-step-badge" data-step-badge>STEP 1/4</span>
    <span data-step-caption>Step 1/4: Parent orchestrator evaluates HandoffOut under its signed AgentManifest (max_depth: 2), stamping Kest-Lineage and signing a per-request Kest-PoP proof.</span>
  </figcaption>
</figure>

## Zero-Trust Identity: SPIFFE &amp; RFC 9449 DPoP -&gt; Kest Charters

Cloud-native distributed systems eliminated static shared secrets and bearer replay with two core standards:

1. **[SPIFFE](https://spiffe.io/):** Attests service identities cryptographically via short-lived workload credentials (`SVID`) rather than static environment keys.
2. **[OAuth 2.0 DPoP (RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449):** Sender-constrains tokens using Proof-of-Possession signatures tied to a client-held private key so intercepted tokens cannot be replayed from an attacker host.

Multi-agent pipelines face an even sharper form of this problem across `Orchestrator -> FastAPI -> FastMCP` hops. If a caller forwards an unverified `X-Agent-Id` or raw session ID header, any compromised downstream tool can claim higher clearance or spawn arbitrary unchartered subagents. Kest closes every hop deterministically:

- **Signed `AgentManifest` Charters:** Orchestrators and declared subagents carry `EdDSA` or `ES256` JWS manifests anchored to an offline `TrustBundle`, checked in Rust with strict `exp` expiration (`now_utc > exp`) and epoch anti-rollback.
- **Monotonic Privilege Attenuation:** During a `HandoffOut` / `HandoffIn` delegation, a child's allowed tools, COI zones, egress classes, and remaining call depth can **only stay equal or shrink**—never expand (`MANIFEST_CEILING_EXCEEDED`). Undeclared child agents fail closed (`SUBAGENT_UNCHARTERED`), and recursive fan-out halts at `MAX_DEPTH_EXCEEDED`.
- **Per-Request `Kest-PoP` &amp; Lineage Clock Bounds:** Callers bind `Kest-Lineage` claims and canonical request parameters under `workload_signer`, verified by `wrap_fastmcp_server` and `KestMiddleware` with `±60s` clock skew tolerance (`CLOCK_SKEW_SECONDS = 60`), alongside `verify_mcp_http_request` HTTP header-body parity (`MCP_HEADER_BODY_MISMATCH`).

> Traditional IAM answers *"is this service token valid?"* Agentic governance also has to prove *"what untrusted data has this lineage touched, how many hops remain, and was the child delegated inside its monotonic charter?"*

## Guarding Every Transport &amp; Catching Unwrapped Tools in CI

Attack traffic naturally seeks the single unguarded side door—an unwrapped `resources/read` handler, a redirect from a public URL to cloud instance metadata, or a newly added Python function that bypasses `KestRuntime.guard(...)`.

<div class="step-cards">
  <div class="step-card">
    <span class="step-num">01</span>
    <div>
      <h4>MCP v2 Dual-Surface Hooks (<code>wrap_fastmcp_server</code> + <code>KestMcpClient</code>)</h4>
      <p>Wraps both <code>call_tool</code> (<code>tools/call</code>) and <code>read_resource</code> (<code>resources/read</code>), enforcing <code>Kest-Lineage</code> + <code>Kest-PoP</code> header-body parity so resources cannot smuggle untrusted payloads past tool-only checks.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">02</span>
    <div>
      <h4>SSRF-Hardened Egress (<code>create_kest_async_client</code>)</h4>
      <p>Resolves DNS and pins socket connections strictly to verified public IP addresses while rejecting HTTP <code>302</code> redirects targeting link-local metadata endpoints (<code>169.254.169.254</code>) or private RFC 1918 ranges.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">03</span>
    <div>
      <h4>LangGraph Parallel Merge (<code>KestToolNode</code> &amp; <code>Lineage.merge</code>)</h4>
      <p>Propagates parent taints across parallel fan-out branches and takes the conservative union on join—preventing a poisoned parallel worker from resetting taint history during state aggregation.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">04</span>
    <div>
      <h4>Shift-Left CI Audit Gates (<code>kest audit static</code> &amp; <code>kest audit runtime</code>)</h4>
      <p>Scans source files statically for unwrapped tools/subagents and runs your test suite under Kest's fail-closed <code>pytest</code> tripwire plugin so regressions fail CI long before deployment.</p>
    </div>
  </div>
</div>

Read the [Framework Adapters Guide](/guides/framework-adapters/), [Subagents &amp; Cross-Hop Lineage Guide](/guides/subagents-and-lineage/), or run the live [MCP Server Example](/examples/mcp-server/) and [FastAPI Service Example](/examples/fastapi-service/).
