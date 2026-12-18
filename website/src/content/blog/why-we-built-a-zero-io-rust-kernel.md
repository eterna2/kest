---
title: "Why We Built a Zero-I/O Pure-Rust Security Kernel for Python Agents"
description: "Bridging Anderson's Reference Monitor principles and AWS Cedar's formal Lean verification into a pure-data Rust crate released over PyO3 abi3-py311."
pubDate: 2026-12-12
author: "Kest Core Engineering"
tags: ["rust", "cedar", "pyo3", "architecture"]
readingTime: "9 min read"
---

<div class="takeaways">
  <p class="takeaways-title">Key Engineering Takeaways (TL;DR)</p>
  <ul>
    <li><strong>LLM-as-a-judge fails reference monitor isolation:</strong> Calling another model to audit every tool call adds round-trip tail latency and inherits the same stochastic prompt-injection failure mode.</li>
    <li><strong>Formally grounded Stage 2 engine:</strong> Kest embeds <strong>AWS Cedar 4.15</strong> (modeled in the <strong>Lean</strong> proof assistant and differentially tested across millions of inputs at OOPSLA 2024) inside a schema-locked evaluator.</li>
    <li><strong>Compile-time Zero-I/O TCB:</strong> <code>crates/kest-kernel</code> forbids <code>fs</code>, <code>net</code>, <code>env</code>, and <code>process</code> syscalls via CI <code>cargo tree</code> checks and Semgrep rules—evaluating Stage 1A/1B/2 in microseconds over PyO3 <code>abi3-py311</code> with the Python GIL released.</li>
  </ul>
</div>

When securing enterprise AI agents, **where** your policy engine runs matters as much as **what** rules it evaluates. Many teams reach for *"LLM-as-a-judge"* guardrails—issuing a second remote inference call before each tool execution. Aside from doubling tail latency, a stochastic judge violates classic **Reference Monitor** isolation: it shares the exact token-confusion failure mode of the agent it tries to constrain.

In 1972, James Anderson formulated three enduring properties of any trustworthy Reference Monitor:

1. **Complete mediation** — every security-relevant action passes through it without bypass.
2. **Tamper-proof isolation** — untrusted application code cannot corrupt the evaluator's state or I/O.
3. **Small, verifiable TCB** — the Trusted Computing Base is compact and deterministic enough to fuzz and audit thoroughly.

In early Python agent stacks, authorization rules, SQLite commits, clocks, HTTP clients, and config parsers frequently share the same dynamic module tree. That coupling breaks determinism, slows fuzzing, and turns subtle runtime side effects into authorization bypasses.

In Kest `v2.0.0`, we enforce a strict boundary across our Rust crates and 4 Python packages: `crates/kest-kernel` (Zero-I/O Rust TCB), `crates/kest-py` (`kest-kernel` PyO3 `abi3-py311` wheel), `packages/kest-runtime` (SQLite WAL store, clocks, PoP signers, and adapters), `packages/kest` (`from kest import ...` default SDK), and `packages/kest-devtools` (CLI, bundle compilers, and CI auditors).

<figure class="bbg-diagram" data-bbg-diagram data-steps="4" data-active-step="1" data-paused="false" data-caption-1="Step 1/4: Async Python handlers (FastAPI, HTTPX, LangGraph, FastMCP) serialize request snapshots and cross PyO3 abi3-py311 with the Python GIL released." data-caption-2="Step 2/4: Inside the Zero-I/O Rust crate—policed by check-kernel-no-io and Semgrep—Stage 1A validates EdDSA/ES256 signatures, JCS hashes, skew, and epochs." data-caption-3="Step 3/4: Stage 1B checks hard invariants first, followed by Stage 2 AWS Cedar 4.15 rules backed by OOPSLA 2024 Lean formal proofs." data-caption-4="Step 4/4: Kernel returns an immutable KernelEffect (ExecutionPermitSpec + state_mutations_json); Python commits SQLite WAL atomically before yielding execution.">
  <div class="bbg-bar">
    <span class="bbg-label">FIG 01 · Zero-I/O Rust Kernel Firewall &amp; PyO3 Bridge</span>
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
    <svg viewBox="0 0 840 315" role="img" aria-label="Diagram showing Python async adapters calling into pure-Rust Stage 1A, Stage 1B, and Cedar 4.15 kernel over PyO3 abi3 with the GIL released">
      <defs>
        <marker id="arr4-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
        </marker>
        <marker id="arr4-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--accent-teal)" />
        </marker>
      </defs>
      <g data-step-group="all">
        <rect x="20" y="24" width="188" height="262" rx="12" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.6" />
        <text x="34" y="48" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">PYTHON RUNTIME (I/O)</text>
        <rect x="290" y="24" width="346" height="262" rx="12" fill="var(--bg-subtle)" stroke="var(--primary)" stroke-width="2" />
        <text x="308" y="48" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">crates/kest-kernel · ZERO-I/O TCB</text>
        <rect x="656" y="24" width="164" height="262" rx="12" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.6" />
        <text x="670" y="48" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">ASSURANCE &amp; PROOFS</text>
      </g>
      <g data-step-group="1">
        <rect x="34" y="66" width="160" height="90" rx="8" fill="var(--bg-elevated)" stroke="var(--accent-teal)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="46" y="88" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">01 · ASYNC CALLERS</text>
        <text x="46" y="110" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="12" font-weight="600">FastAPI / LangGraph</text>
        <text x="46" y="129" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="12">HTTPX / FastMCP v2</text>
        <text x="46" y="147" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">from kest import ...</text>
        <line x1="208" y1="108" x2="286" y2="108" stroke="var(--primary)" stroke-width="2.2" class="bbg-flow-line" marker-end="url(#arr4-neutral)" />
        <text x="218" y="96" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">PyO3 abi3</text>
        <text x="215" y="125" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">GIL Release</text>
      </g>
      <g data-step-group="2">
        <rect x="308" y="66" width="310" height="58" rx="8" fill="var(--bg-elevated)" stroke="var(--border-strong)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="322" y="88" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02 · STAGE 1A CRYPTO &amp; PROTOCOL</text>
        <text x="322" y="110" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="11">EdDSA / ES256 · JCS · ±60s skew · epoch check</text>
        <rect x="668" y="66" width="140" height="94" rx="8" fill="var(--teal-soft)" stroke="var(--accent-teal)" stroke-width="1.5" />
        <text x="680" y="88" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">ZERO-I/O CI GATE</text>
        <text x="680" y="109" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">check-kernel-no-io</text>
        <text x="680" y="129" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">Semgrep bans</text>
        <text x="680" y="147" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">fs/net/env/proc</text>
      </g>
      <g data-step-group="3">
        <rect x="308" y="136" width="310" height="64" rx="8" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="322" y="158" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">03 · STAGE 1B HARD INVARIANTS</text>
        <text x="322" y="179" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">Session Lock · Ceiling · COI · Deputy · Trifecta</text>
        <rect x="308" y="212" width="310" height="58" rx="8" fill="var(--primary-soft)" stroke="var(--primary)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="322" y="234" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">03B · STAGE 2 AWS CEDAR 4.15</text>
        <text x="322" y="255" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">ToolCall / HandoffOut · Deny-by-default</text>
        <rect x="668" y="174" width="140" height="96" rx="8" fill="var(--bg-elevated)" stroke="var(--border-strong)" stroke-width="1.5" />
        <text x="680" y="196" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">OOPSLA 2024 CEDAR</text>
        <text x="680" y="217" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="11">Lean proof model</text>
        <text x="680" y="237" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">Millions of diff tests</text>
        <text x="680" y="257" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">vs. Rust engine</text>
      </g>
      <g data-step-group="4">
        <line x1="286" y1="224" x2="208" y2="224" stroke="var(--accent-teal)" stroke-width="2.2" class="bbg-flow-line" marker-end="url(#arr4-teal)" />
        <text x="210" y="212" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">KernelEffect</text>
        <text x="213" y="241" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">Permit+Spec</text>
        <rect x="34" y="174" width="160" height="96" rx="8" fill="var(--pass-soft)" stroke="var(--pass-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="46" y="196" fill="var(--pass-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04 · WAL COMMIT</text>
        <text x="46" y="217" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="700">CoalescedCommitCoordinator</text>
        <text x="46" y="237" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">SqliteCoalescedStore</text>
        <text x="46" y="256" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="11">Atomic before permit yield</text>
      </g>
    </svg>
  </div>
  <figcaption class="bbg-caption">
    <span class="bbg-step-badge" data-step-badge>STEP 1/4</span>
    <span data-step-caption>Step 1/4: Async Python handlers (FastAPI, HTTPX, LangGraph, FastMCP) serialize request snapshots and cross PyO3 abi3-py311 with the Python GIL released.</span>
  </figcaption>
</figure>

## Why We Embedded AWS Cedar 4.15 Inside the Kernel

Rather than inventing an ad-hoc policy syntax with ambiguous precedence rules, Stage 2 of `crates/kest-kernel` embeds **[AWS Cedar](https://www.cedarpolicy.com/) (`4.15`)**.

Presented at **OOPSLA 2024** (*"Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization"*), Cedar is backed by an executable formal specification in the **Lean theorem prover**. AWS automated-reasoning engineers mathematically proved Cedar's validation soundness and logical equivalence properties—then ran millions of randomized differential test cases verifying that Cedar's production Rust evaluator matches the formal Lean specification identically.

Embedding Cedar `4.15` behind Kest's Stage 1A/1B gates gives teams:

- **Default-deny authorization:** Unmatched requests fail closed (`CEDAR_DEFAULT_DENY`), and explicit `forbid` statements always override `permit`.
- **Canonical schema enforcement:** Policy bundles are validated against Kest's fixed schema (`Kest::Agent`, `Kest::Tool` attributes `{tool_id, egress_class, mutation_class, zone_id, coi_group}`, actions `ToolCall` &amp; `HandoffOut`) so typos fail before runtime.
- **Unconditional kernel precedence:** Org Cedar policies can constrain tools freely, yet they can never bypass Stage 1B security invariants (`LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`).

## Enforcing Zero I/O at Compile Time and in CI

`crates/kest-kernel/Cargo.toml` is barred from linking `pyo3`, `tokio`, `reqwest`, `rusqlite`, `sqlx`, or `hyper`. Our CI monorepo gate (`kest-monorepo:check-kernel-no-io`) audits the full `cargo tree -p kest-kernel` dependency closure, and custom Semgrep rules block `std::fs`, `std::net`, `std::process`, or `std::env` anywhere inside `crates/kest-kernel/src/`.

> A security kernel that cannot open a socket, read environment variables, or touch the filesystem has no hidden side channels—given identical canonical inputs, `CompiledBundle.evaluate(...)` always yields the exact same `KernelEffect`.

## GIL Release, ABI Stability &amp; Production Package Boundaries

Over PyO3 `abi3-py311`, `CompiledBundle.evaluate(...)` parses request JSON snapshots into Rust, **releases the Python GIL**, evaluates Stage 1A + Stage 1B + Stage 2 Cedar in microseconds, and returns a `KernelEffect` containing an `ExecutionPermitSpec` plus deterministic `state_mutations_json`. `KestRuntime` then persists those state mutations and signed ledger records via `CoalescedCommitCoordinator` cleanly on the Python I/O side.

<div class="callout-box">
  <p class="callout-title">Production Packaging Note</p>
  <p>Keeping all I/O out of <code>crates/kest-kernel</code> keeps the deployment footprint small: production containers install <code>kest</code> or lightweight <code>kest-runtime</code> (which pulls the prebuilt <code>kest-kernel</code> binary wheel automatically), while developer machines and CI runners add <code>kest[cli]</code> / <code>kest-devtools</code> for key generation, bundle signing, and auditing.</p>
</div>

Inspect the FFI types in the [Rust Kernel FFI Reference](/reference/rust-kernel-ffi/), review the [Kernel Architecture Overview](/architecture/overview/), or install via [Getting Started](/guides/getting-started/).
