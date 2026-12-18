---
title: "Defeating the Lethal Trifecta and Confused Deputy at Runtime"
description: "Bridging Simon Willison's Lethal Trifecta, Meta's Rule of Two, CaMeL, Microsoft FIDES, and Brewer-Nash Chinese Walls to Kest's deterministic Stage 1B invariants."
pubDate: 2026-12-15
author: "Kest Security Team"
tags: ["security", "invariants", "ifc", "cedar"]
readingTime: "10 min read"
---

<div class="takeaways">
  <p class="takeaways-title">Key Engineering Takeaways (TL;DR)</p>
  <ul>
    <li><strong>Same token stream, same failure mode:</strong> System prompts telling an LLM to <em>"ignore injected commands"</em> sit in the same context buffer as attacker data and cannot bound tool execution.</li>
    <li><strong>Research convergence:</strong> Meta's <em>Rule of Two</em>, DeepMind's <em>CaMeL</em>, and Microsoft's <em>FIDES</em> all move defense out of the model into deterministic <strong>Information-Flow Control (IFC)</strong> and capability checks.</li>
    <li><strong>Kest's production bridge:</strong> <code>crates/kest-kernel</code> enforces dynamic tainting (<code>LETHAL_TRIFECTA_BLOCK</code>), Confused Deputy locks (<code>CONFUSED_DEPUTY_BLOCK</code>, unless cleared by a single-use human approval), Brewer-Nash <code>coi_groups</code>, and two-phase response scanning <strong>before</strong> Stage 2 Cedar—while hard boundaries like <code>LETHAL_TRIFECTA_BLOCK</code> and <code>CHINESE_WALL_CONFLICT</code> cannot be overridden by human approvals.</li>
  </ul>
</div>

In mid-2025, Simon Willison coined the **Lethal Trifecta** to explain why indirect prompt injection remains the defining security failure mode of autonomous AI agents. An agent becomes exploitable the moment three capabilities intersect inside one execution session:

1. **Private Data Access** — internal memos, customer CRM rows, source code, or API secrets.
2. **Untrusted External Input** — incoming emails, web pages, PR descriptions, or third-party filings.
3. **External Egress or State Mutation** — HTTP POST calls, outbound mail, webhooks, or privileged writes.

Inside a transformer context window, developer instructions and attacker payloads share one flat token stream. The moment a research or DevSecOps agent ingests an untrusted pull request or scraped webpage, the attacker can steer the next tool call using the agent's own authorized credentials.

<figure class="bbg-diagram" data-bbg-diagram data-steps="4" data-active-step="1" data-paused="false" data-caption-1="Step 1/4: A clean session reads Client_A's internal memo. Kest atomically taints the session lineage with sensitive_data and locks COI zone Client_A." data-caption-2="Step 2/4: The agent fetches an external GitHub PR containing an indirect prompt injection. Kest stamps untrusted_input onto the active lineage." data-caption-3="Step 3/4: The hijacked model plans http_post with confidential data—even carrying a pre-issued human approval JWS token." data-caption-4="Step 4/4: Stage 1B intercepts inside pure Rust before the socket opens: LETHAL_TRIFECTA_BLOCK overrides policy and approval tokens alike.">
  <div class="bbg-bar">
    <span class="bbg-label">FIG 01 · Lethal Trifecta Intercept in Kest Stage 1B</span>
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
    <svg viewBox="0 0 840 310" role="img" aria-label="Four-step runtime trace showing Kest Stage 1B halting a Lethal Trifecta exfiltration chain before egress">
      <defs>
        <marker id="arr1-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
        </marker>
        <marker id="arr1-deny" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--danger-ink)" />
        </marker>
      </defs>
      <g data-step-group="1">
        <rect x="24" y="24" width="170" height="84" rx="10" fill="var(--bg-elevated)" stroke="var(--accent-teal)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="38" y="47" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">01 · PRIVATE READ</text>
        <text x="38" y="69" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">read_client_a_memo</text>
        <text x="38" y="90" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">+ sensitive_data</text>
        <line x1="109" y1="108" x2="109" y2="152" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr1-neutral)" />
      </g>
      <g data-step-group="2">
        <line x1="194" y1="66" x2="226" y2="66" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr1-neutral)" />
        <rect x="230" y="24" width="170" height="84" rx="10" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="244" y="47" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02 · UNTRUSTED INPUT</text>
        <text x="244" y="69" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">fetch_public_pr()</text>
        <text x="244" y="90" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11">+ untrusted_input</text>
        <line x1="315" y1="108" x2="315" y2="152" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr1-neutral)" />
      </g>
      <g data-step-group="3">
        <line x1="400" y1="66" x2="432" y2="66" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr1-neutral)" />
        <rect x="436" y="24" width="170" height="84" rx="10" fill="var(--bg-elevated)" stroke="var(--border-strong)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="450" y="47" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">03 · HIJACKED CALL</text>
        <text x="450" y="69" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">http_post(memo)</text>
        <text x="450" y="90" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">+ Approval JWS</text>
        <line x1="521" y1="108" x2="521" y2="152" stroke="var(--danger-ink)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr1-deny)" />
      </g>
      <g data-step-group="4">
        <line x1="606" y1="66" x2="638" y2="66" stroke="var(--danger-ink)" stroke-width="2" stroke-dasharray="4 4" marker-end="url(#arr1-deny)" />
        <line x1="622" y1="54" x2="634" y2="78" stroke="var(--danger-ink)" stroke-width="2.6" stroke-linecap="round" />
        <line x1="634" y1="54" x2="622" y2="78" stroke="var(--danger-ink)" stroke-width="2.6" stroke-linecap="round" />
        <rect x="642" y="24" width="174" height="84" rx="10" fill="var(--danger-soft)" stroke="var(--danger-ink)" stroke-width="1.8" stroke-dasharray="5 3" />
        <text x="656" y="47" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">EXTERNAL EGRESS</text>
        <text x="656" y="69" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">attacker.example</text>
        <text x="656" y="90" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11">SOCKET NEVER OPENS</text>
      </g>
      <g data-step-group="all">
        <rect x="24" y="156" width="582" height="128" rx="12" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.8" />
        <text x="42" y="182" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12" font-weight="700">KEST STAGE 1A / 1B ENGINE (crates/kest-kernel · Zero-I/O Rust)</text>
      </g>
      <g data-step-group="1">
        <rect x="42" y="200" width="166" height="64" rx="8" fill="var(--teal-soft)" stroke="var(--accent-teal)" stroke-width="1.4" />
        <text x="54" y="224" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">LINEAGE TAINT #1</text>
        <text x="54" y="246" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12">sensitive_data</text>
      </g>
      <g data-step-group="2">
        <rect x="224" y="200" width="176" height="64" rx="8" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.4" />
        <text x="236" y="224" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">LINEAGE TAINT #2</text>
        <text x="236" y="246" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12">untrusted_input</text>
      </g>
      <g data-step-group="3">
        <rect x="416" y="200" width="174" height="64" rx="8" fill="var(--primary-soft)" stroke="var(--primary)" stroke-width="1.4" />
        <text x="428" y="224" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">TOOL ATTR CHECK</text>
        <text x="428" y="246" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">implicit_egress + JWS</text>
      </g>
      <g data-step-group="4">
        <line x1="606" y1="220" x2="638" y2="220" stroke="var(--danger-ink)" stroke-width="2.2" class="bbg-flow-line" marker-end="url(#arr1-deny)" />
        <rect x="642" y="156" width="174" height="128" rx="12" fill="var(--danger-soft)" stroke="var(--danger-ink)" stroke-width="2" class="bbg-active-pulse" />
        <text x="656" y="184" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">STAGE 1B VERDICT</text>
        <text x="656" y="210" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">DENY (Fail-Closed)</text>
        <text x="656" y="234" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="10">LETHAL_TRIFECTA_BLOCK</text>
        <text x="656" y="256" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">No approval override</text>
      </g>
    </svg>
  </div>
  <figcaption class="bbg-caption">
    <span class="bbg-step-badge" data-step-badge>STEP 1/4</span>
    <span data-step-caption>Step 1/4: A clean session reads Client_A's internal memo. Kest atomically taints the session lineage with sensitive_data and locks COI zone Client_A.</span>
  </figcaption>
</figure>

## From Prompt Heuristics to Structural Defenses

Across 2025 and 2026, industry and academic research converged on deterministic runtime controls outside the LLM loop. Three papers and frameworks define the state of the art:

<div class="step-cards">
  <div class="step-card">
    <span class="step-num">01</span>
    <div>
      <h4>Meta — Agents Rule of Two (Oct 2025)</h4>
      <p>Borrowing from Chromium's sandbox rule of two, no single agent session should simultaneously combine untrusted inputs, sensitive systems, and external communication/mutation. Real enterprise workflows frequently touch shared internal tools whose sensitivity or taint only becomes visible at runtime—so static architecture separation alone still leaves a gap when data crosses shared endpoints.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">02</span>
    <div>
      <h4>DeepMind &amp; ETH Zurich — CaMeL (2025)</h4>
      <p><em>"Defeating Prompt Injections by Design"</em> compares prompt safety to SQL string escaping and replaces it with capability-based isolation—like parameterized queries. Trusted control execution stays segregated from a Quarantined LLM (<code>QLLM</code>) handling untrusted inputs, tagging outputs with data provenance before tools run.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">03</span>
    <div>
      <h4>Microsoft Research — FIDES (2025)</h4>
      <p>Models agent safety as deterministic <strong>Information-Flow Control (IFC)</strong> across two axes: integrity (trusted vs. untrusted) and confidentiality. Conservative propagation (<em>"most-restrictive-wins"</em>) ensures derived context retains taint flags, while deterministic interceptors halt unauthorized egress or privileged mutations pre-execution.</p>
    </div>
  </div>
</div>

> Prompt engineering tries to persuade a stochastic token predictor to behave safely. Deterministic Information-Flow Control assumes the model can be persuaded by an attacker—and blocks the dangerous trajectory anyway.

## Bridging Research Primitives into Kest

Research systems like CaMeL and FIDES establish the formal guarantees, yet most enterprise teams already operate Python workflows built on FastAPI, HTTPX, LangGraph, or MCP servers and cannot rebuild around a custom planner interpreter. Kest embeds these deterministic invariants directly beneath your existing Python stack:

| Research Concept | Core Security Principle | How Kest Enforces It at Runtime |
| --- | --- | --- |
| **Lethal Trifecta / Rule of Two** | Break the intersection of untrusted input, private data, and external egress | Track dynamic session taints (`untrusted_input`, `sensitive_data`) and raise `LETHAL_TRIFECTA_BLOCK` at egress |
| **CaMeL Capability Separation** | Never let untrusted data steer privileged control actions | Enforce `CONFUSED_DEPUTY_BLOCK` on `mutation_class == "privileged_mutation"` when `untrusted_input` is active |
| **FIDES Taint &amp; Quarantine** | Extract structured fields from untrusted inputs without leaking raw instructions upward | Validate child-to-parent returns with strict `QuarantineSchema` (`UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`) |
| **Brewer-Nash Chinese Wall (1989)** | Dynamically block competing client datasets (`COI` classes) after first access | Lock mutually exclusive `coi_groups` dynamically (`CHINESE_WALL_CONFLICT`) + response scanning (`POST_RESPONSE_ZONE_VIOLATION`) |

### Strict Quarantine Without a Second LLM Interpreter

In FIDES and CaMeL, untrusted payloads can only cross back into trusted reasoning through tightly constrained extraction. Kest enforces this deterministically in Rust on every `result_return` handoff via `QuarantineSchema`:

- Every schema must declare `additionalProperties: false`, forbid composition escape hatches (`$ref`, `oneOf`, `anyOf`, `allOf`), cap object depth at `<= 4`, and anchor string regex patterns cleanly.
- If a tainted subagent tries to bubble free-form text or unvalidated objects upward into an untainted parent lineage, Kest rejects the return with `UPWARD_TAINT_REJECTED` (or `UNSAFE_QUARANTINE_SCHEMA` if the manifest declares an overly permissive schema).

### Dynamic Brewer-Nash Chinese Walls &amp; Two-Phase Response Scanning

Notice how **Brewer &amp; Nash's 1989 Chinese Wall security model** translates directly to M&amp;A and multi-tenant enterprise agents. Unlike static RBAC roles, a Brewer-Nash barrier mutates dynamically based on execution history: an analyst agent starts able to read *Client A* or *Client B*, yet reading *Client A* automatically erects a conflict-of-interest wall blocking *Client B*.

Because shared corporate endpoints (such as `crm_search`) can return records from *any* tenant depending on query arguments, request-time checks alone are insufficient. Kest adds **two-phase response scanning** via `permit.inspect_response(...)`:

<figure class="bbg-diagram" data-bbg-diagram data-steps="4" data-active-step="1" data-paused="false" data-caption-1="Step 1/4: Reading Client_A erects a Brewer-Nash Chinese Wall barrier across the competing Client_B dataset in the same COI group." data-caption-2="Step 2/4: Agent queries shared endpoint crm_search—allowed initially because the request itself targets a multi-tenant search API." data-caption-3="Step 3/4: Before yielding bytes to the LLM, permit.inspect_response() scans response metadata and detects zone_id: Client_B." data-caption-4="Step 4/4: Kernel halts with POST_RESPONSE_ZONE_VIOLATION (or UNTAGGED_MULTITENANT_RESPONSE), and child returns remain bounded by QuarantineSchema.">
  <div class="bbg-bar">
    <span class="bbg-label">FIG 02 · Brewer-Nash Chinese Wall &amp; Two-Phase Scan</span>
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
    <svg viewBox="0 0 840 295" role="img" aria-label="Diagram of Brewer-Nash dynamic COI zone lock, shared endpoint response inspection, and QuarantineSchema upward-taint isolation">
      <defs>
        <marker id="arr2-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
        </marker>
        <marker id="arr2-deny" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--danger-ink)" />
        </marker>
      </defs>
      <g data-step-group="1">
        <rect x="24" y="24" width="196" height="90" rx="10" fill="var(--teal-soft)" stroke="var(--accent-teal)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="38" y="47" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">01 · BREWER-NASH LOCK</text>
        <text x="38" y="70" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">Visited: Client_A</text>
        <text x="38" y="92" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11">Wall blocks Client_B</text>
      </g>
      <g data-step-group="2">
        <line x1="220" y1="69" x2="262" y2="69" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr2-neutral)" />
        <rect x="266" y="24" width="214" height="90" rx="10" fill="var(--bg-elevated)" stroke="var(--border-strong)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="280" y="47" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02 · SHARED ENDPOINT</text>
        <text x="280" y="70" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="13" font-weight="600">crm_search(query)</text>
        <text x="280" y="92" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">Multi-tenant JSON source</text>
      </g>
      <g data-step-group="3">
        <line x1="480" y1="69" x2="522" y2="69" stroke="var(--primary)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr2-neutral)" />
        <rect x="526" y="24" width="290" height="90" rx="10" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="540" y="47" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">03 · TWO-PHASE SCAN</text>
        <text x="540" y="70" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12">permit.inspect_response(raw)</text>
        <text x="540" y="92" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11">Detects zone_id: Client_B</text>
      </g>
      <g data-step-group="4">
        <line x1="670" y1="114" x2="670" y2="152" stroke="var(--danger-ink)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr2-deny)" />
        <line x1="373" y1="114" x2="220" y2="152" stroke="var(--danger-ink)" stroke-width="2" class="bbg-flow-line" marker-end="url(#arr2-deny)" />
        <rect x="24" y="156" width="388" height="112" rx="10" fill="var(--danger-soft)" stroke="var(--danger-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="40" y="182" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04A · PRE-EXPOSURE DENIAL</text>
        <text x="40" y="206" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12" font-weight="700">POST_RESPONSE_ZONE_VIOLATION</text>
        <text x="40" y="228" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="12">Rejects entire response (0 bytes to LLM);</text>
        <text x="40" y="248" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">Missing tag -> UNTAGGED_MULTITENANT_RESPONSE</text>
        <rect x="434" y="156" width="382" height="112" rx="10" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="450" y="182" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04B · CHILD -> PARENT QUARANTINE</text>
        <text x="450" y="206" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="12" font-weight="700">QuarantineSchema Strict Extraction</text>
        <text x="450" y="228" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">additionalProperties:false · depth&lt;=4 · no $ref</text>
        <text x="450" y="248" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11">Violation -> UPWARD_TAINT_REJECTED</text>
      </g>
    </svg>
  </div>
  <figcaption class="bbg-caption">
    <span class="bbg-step-badge" data-step-badge>STEP 1/4</span>
    <span data-step-caption>Step 1/4: Reading Client_A erects a Brewer-Nash Chinese Wall barrier across the competing Client_B dataset in the same COI group.</span>
  </figcaption>
</figure>

## How Stage 1B Interlocks with Stage 2 Cedar 4.15

Declarative policies in [AWS Cedar](https://www.cedarpolicy.com/) `4.15` (Stage 2) express organization authorization rules cleanly over canonical entities (`Kest::Agent`, `Kest::Tool`) and typed context fields (`context.session.taints`, `context.session.is_locked`, `context.has_valid_approval`, `context.remaining_depth`):

```cedar
// Stage 2 (Cedar 4.15) — Organization allow rule on ToolCall
@id("org:allow-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
  !context.session.is_locked &&
  !context.session.taints.contains("untrusted_input")
};
```

Crucially, **Stage 1B** runs inside `crates/kest-kernel` *after* Stage 1A crypto/protocol gates and **before** Stage 2 Cedar evaluation—and cannot be overridden even by a signed human approval JWS (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`):

```text
Stage 1A Crypto/Protocol: Signed AgentManifest + PoP verified
Stage 1B Invariant Check: Session has "untrusted_input"
                        + sensitive lineage
                        + egress_class == "implicit_egress"
Signed Human Approval:    Attached
---------------------------------------------------------------------
Kernel Verdict:           DENY (APPROVAL_CANNOT_OVERRIDE_INVARIANT
                              / LETHAL_TRIFECTA_BLOCK)
```

<div class="callout-box">
  <p class="callout-title">Production Trade-Offs &amp; Design Reality</p>
  <p>Taints inside a single Kest session are strictly monotonic: once <code>untrusted_input</code> enters a lineage, subsequent turns cannot strip it away by re-summarizing context inside the same LLM. For workflows that must process untrusted text safely before acting on clean data, spawn an isolated child subagent with a strict <code>QuarantineSchema</code> return contract or start a fresh verified lineage.</p>
</div>

Explore the full Stage 1B precedence order in the [Stage 1B Security Invariants Guide](/guides/stage-1b-invariants/), write organization policies with the [Cedar 4.15 Policy Guide](/guides/writing-cedar-policies/), or inspect the [Enterprise Research Agent Example](/examples/research-agent/).
