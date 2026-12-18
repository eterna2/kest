---
title: "Tamper-Evident Agent Forensics with SQLite WAL and Merkle DAGs"
description: "Bridging IETF RFC 8785 JCS, transparency logs (Sigstore), and IETF SCITT audit concepts to Kest's hash-chained SQLite WAL ledgers and offline peer witness verification."
pubDate: 2026-12-18
author: "Kest Core Engineering"
tags: ["merkle-dag", "rfc-8785", "scitt", "sqlite", "forensics"]
readingTime: "9 min read"
cliDemoTab: "verify"
---

<div class="takeaways">
  <p class="takeaways-title">Key Engineering Takeaways (TL;DR)</p>
  <ul>
    <li><strong>Why SIEM logs fail agent incidents:</strong> Prompt-injected agents invoke tools using their own valid service tokens, blending into ordinary operational telemetry.</li>
    <li><strong>Standards-backed integrity:</strong> Kest bridges <strong>IETF RFC 8785 (JCS)</strong> deterministic serialization, <strong>Sigstore</strong>-style append-only cryptographic signing, and <strong>IETF SCITT</strong> payload-free receipt verification.</li>
    <li><strong>Causal Merkle DAG + Witness anti-truncation:</strong> <code>CoalescedCommitCoordinator</code> commits hash-linked JWS entries to SQLite WAL (<code>synchronous="FULL"</code>) pre-yield, and <code>kest verify --witness-ledger</code> catches disk tail truncation completely offline.</li>
  </ul>
</div>

Blocking a bad tool call at runtime solves only half of enterprise compliance. Months after deployment—during a SOC 2 audit, incident triage, or regulatory inquiry—teams face three concrete forensics questions:

1. *Which exact external fetch or document flipped this session into an untrusted state?*
2. *Which parent session and child charter authorized a downstream MCP call across parallel branches?*
3. *How can an external auditor verify offline that rows were never altered or silently deleted from the tail of the ledger?*

## Why Flat Logs Break on Distributed Multi-Agent Workflows

High-assurance software supply chains converged on three cryptographic primitives to make operational records verifiable without trusting the host that wrote them:

<div class="step-cards">
  <div class="step-card">
    <span class="step-num">01</span>
    <div>
      <h4>Deterministic Bytes via IETF <a href="https://www.rfc-editor.org/rfc/rfc8785">RFC 8785 (JCS)</a></h4>
      <p>Standard JSON serializers vary key ordering, whitespace, and numeric formatting—causing identical objects to hash differently across Python, Rust, and verifier scripts. Kest routes every ledger record through Rust <code>canonicalize_jcs</code> before hashing or signing.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">02</span>
    <div>
      <h4>Tamper-Evident Transparency Logs (<a href="https://www.sigstore.dev/">Sigstore</a> / Certificate Transparency)</h4>
      <p>Append-only cryptographic logs turn silent edits into broken hash chains. Every Kest ledger entry carries an <code>EdDSA</code> or <code>ES256</code> signature from <code>ledger_signer</code> plus parent digest links verified offline against <code>trust_bundle.json</code>.</p>
    </div>
  </div>
  <div class="step-card">
    <span class="step-num">03</span>
    <div>
      <h4>IETF SCITT Privacy-Preserving Receipts</h4>
      <p><em>Supply Chain Integrity, Transparency, and Trust (SCITT)</em> architectures decouple verifiable signed receipts from raw sensitive data—mirroring Kest's <code>kest explain</code> causal summaries, which expose <code>first_untrusted_entry_id</code> and <code>denial_code</code> without printing customer PII.</p>
    </div>
  </div>
</div>

Because agents branch concurrently (`KestToolNode` / `Lineage.merge` in LangGraph) and cross process boundaries (`handoff_out`, `handoff_in`, `result_return`), causal lineage is a **Directed Acyclic Graph (DAG)**—not a flat append-only text file.

<figure class="bbg-diagram" data-bbg-diagram data-steps="4" data-active-step="1" data-paused="false" data-caption-1="Step 1/4: Before yielding a permit, CoalescedCommitCoordinator commits canonicalized (RFC 8785 JCS) root entry ent-01 (seq=0) signed with EdDSA/ES256 into SQLite WAL (synchronous='FULL')." data-caption-2="Step 2/4: Within primary.db, sequential commits form an unbroken contiguous chain (seq=1 ent-02 -> seq=2 ent-03 handoff_out), while LangGraph Lineage.merge reconciles branch taints in memory before the next commit." data-caption-3="Step 3/4: On cross-service HandoffIn, downstream-mcp.db writes a 2-parent Merkle DAG entry [local_prev, tip_hash(ent-03)] via witnessed_peer—pinning ent-03 even if an attacker later truncates primary.db." data-caption-4="Step 4/4: Air-gapped kest verify --witness-ledger catches the tail truncation using only public keys in trust_bundle.json, and kest explain pinpoints first_untrusted_entry_id.">
  <div class="bbg-bar">
    <span class="bbg-label">FIG 01 · Causal Merkle DAG &amp; Cross-Service Witness Check</span>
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
    <svg viewBox="0 0 840 310" role="img" aria-label="Diagram of contiguous session hash chains in SQLite WAL, cross-service 2-parent HandoffIn witness pinning against tail truncation, and offline kest verify and explain triage">
      <defs>
        <marker id="arr5-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
        </marker>
        <marker id="arr5-deny" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--danger-ink)" />
        </marker>
      </defs>
      <g data-step-group="1">
        <rect x="20" y="36" width="152" height="92" rx="10" fill="var(--pass-soft)" stroke="var(--pass-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="32" y="58" fill="var(--pass-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">01 · ent-01 (seq=0)</text>
        <text x="32" y="80" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">JCS + EdDSA JWS</text>
        <text x="32" y="101" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">WAL sync="FULL"</text>
      </g>
      <g data-step-group="2">
        <line x1="172" y1="82" x2="206" y2="82" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr5-neutral)" />
        <rect x="210" y="36" width="174" height="92" rx="8" fill="var(--teal-soft)" stroke="var(--accent-teal)" stroke-width="1.6" class="bbg-active-pulse" />
        <text x="222" y="58" fill="var(--accent-teal)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02A · ent-02 (seq=1)</text>
        <text x="222" y="80" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10.5">read_client_a_memo</text>
        <text x="222" y="101" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">prev = H(ent-01)</text>
        <line x1="384" y1="62" x2="418" y2="62" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr5-neutral)" />
        <rect x="422" y="20" width="190" height="68" rx="8" fill="var(--amber-soft)" stroke="var(--accent-amber)" stroke-width="1.6" class="bbg-active-pulse" />
        <text x="434" y="42" fill="var(--accent-amber)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">02B · ent-03 (seq=2)</text>
        <text x="434" y="61" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10.5">handoff_out -&gt; MCP</text>
        <text x="434" y="78" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">prev = H(ent-02)</text>
      </g>
      <g data-step-group="3">
        <line x1="517" y1="88" x2="517" y2="100" stroke="var(--primary)" stroke-width="1.8" class="bbg-flow-line" marker-end="url(#arr5-neutral)" />
        <rect x="422" y="104" width="190" height="64" rx="8" fill="var(--primary-soft)" stroke="var(--primary)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="434" y="124" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="700">03 · PEER HANDOFF_IN</text>
        <text x="434" y="143" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="10">mcp.db: 2-parent DAG link</text>
        <text x="434" y="159" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="9.5">[local_prev, tip(ent-03)]</text>
        <line x1="612" y1="54" x2="648" y2="75" stroke="var(--danger-ink)" stroke-width="2" stroke-dasharray="4 4" marker-end="url(#arr5-deny)" />
        <rect x="652" y="42" width="168" height="94" rx="10" fill="var(--danger-soft)" stroke="var(--danger-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="664" y="65" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">TAIL TRUNCATION</text>
        <text x="664" y="88" fill="var(--ink)" font-family="DM Sans, sans-serif" font-size="12">Attacker deletes ent-03</text>
        <text x="664" y="108" fill="var(--ink-muted)" font-family="JetBrains Mono, monospace" font-size="10">from primary.db</text>
        <text x="664" y="126" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="10">Caught by witness mismatch</text>
      </g>
      <g data-step-group="4">
        <rect x="20" y="190" width="392" height="96" rx="10" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="34" y="214" fill="var(--primary-active)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04A · kest verify --witness-ledger (OFFLINE)</text>
        <text x="34" y="237" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">kest_kernel.verify_ledger_chain(...)</text>
        <text x="34" y="257" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="12">Checks JCS digests, JWS sigs &amp; cross-DB tail pins</text>
        <text x="34" y="275" fill="var(--danger-ink)" font-family="JetBrains Mono, monospace" font-size="10">Missing witness anchor -&gt; Non-zero fail</text>
        <rect x="432" y="190" width="388" height="96" rx="10" fill="var(--pass-soft)" stroke="var(--pass-ink)" stroke-width="1.8" class="bbg-active-pulse" />
        <text x="446" y="214" fill="var(--pass-ink)" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">04B · kest explain (ZERO CUSTOMER PII)</text>
        <text x="446" y="237" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">first_untrusted_entry_id: "ent-a1b2..."</text>
        <text x="446" y="257" fill="var(--ink)" font-family="JetBrains Mono, monospace" font-size="11">denial_code: "LETHAL_TRIFECTA_BLOCK"</text>
        <text x="446" y="275" fill="var(--ink-muted)" font-family="DM Sans, sans-serif" font-size="12">Air-gapped triage using public keys only</text>
      </g>
    </svg>
  </div>
  <figcaption class="bbg-caption">
    <span class="bbg-step-badge" data-step-badge>STEP 1/4</span>
    <span data-step-caption>Step 1/4: Before yielding a permit, CoalescedCommitCoordinator commits canonicalized (RFC 8785 JCS) root entry ent-01 (seq=0) signed with EdDSA/ES256 into SQLite WAL (synchronous='FULL').</span>
  </figcaption>
</figure>

## Commit-Before-Yield Durability in SQLite WAL

Before `KestRuntime.guard(...)` yields control to any user handler, `CoalescedCommitCoordinator` groups decision state and ledger mutations into an atomic write inside `SqliteCoalescedStore(..., synchronous="FULL")`:

- Payload JSON is normalized cleanly via `canonicalize_jcs` ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)).
- Entries are signed under `ledger_signer` (`EdDSA` or `ES256`) and chained directly to preceding parent digests.
- Crashing the Python worker immediately after an allowed or denied tool call cannot drop the decision entry—because durability happened *before* execution opened.

> Hash chaining within one database proves internal consistency; cross-service witness pointers defeat silent tail deletion when an adversary compromises a single host's disk.

## Defeating Silent Tail Truncation Offline

Auditors run `kest verify` completely air-gapped from production signing keys and live endpoints, relying solely on public verification keys in `trust_bundle.json`:

```bash
kest verify \
  --ledger primary.db \
  --witness-ledger downstream-mcp.db \
  --trust-bundle trust_bundle.json \
  --json
```

`kest verify` invokes `kest_kernel.verify_ledger_chain(...)` to validate every JWS signature, check unbroken Merkle DAG parent digests, and assert that every cross-service witness pointer recorded in `downstream-mcp.db` still exists intact in `primary.db`.

Once verified, security teams reconstruct the incident timeline without exposing customer secrets or raw prompts:

```bash
kest explain \
  --ledger primary.db \
  --session-id sess-ma-diligence \
  --trust-bundle trust_bundle.json \
  --json
```

<div class="callout-box">
  <p class="callout-title">Operational Forensics Playbook</p>
  <p>Always archive <code>trust_bundle.json</code> snapshots alongside rotated <code>ledger_signer</code> keys so historical audit runs remain verifiable offline months later. Even if a signing key rotates cleanly across epochs, the original public key entry in your TrustBundle lets <code>kest verify</code> validate historic ledgers without decrypting production payloads.</p>
</div>

Learn more in the [Auditing &amp; Offline Forensics Guide](/guides/auditing-and-forensics/), inspect all CLI flags in the [kest CLI Reference](/reference/cli/), or run the [Enterprise DevSecOps Agent Example](/examples/devsecops-agent/).
