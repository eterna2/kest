# Kest v2: Enterprise Contextual Policy & Lineage Engine

*   **Author:** Eterna2
*   **Status:** Approved — Implementation Baseline
*   **Date:** 2026-12-17

---

## Overview

Kest v2 is an enterprise backend and SDK contextual-policy engine that enforces stateful security boundaries across autonomous AI agents, sub-agents, MCP servers, and downstream APIs. Unlike static tool allowlists or passive observability logs, Kest tracks what an agent—or any parent, sub-agent, or upstream caller in the same run—has already read or accessed, and uses that cryptographically verified execution lineage to allow or block every subsequent action before external side effects occur.

Kest v2 pairs a compiled, pure-data Rust policy and verification core ([`crates/kest-kernel`](../../crates/kest-kernel/)) with a minimal Python backend SDK ([`packages/kest-runtime`](../../packages/kest-runtime/) via [`crates/kest-py`](../../crates/kest-py/)), the top-level meta-package ([`packages/kest`](../../packages/kest/)), framework boundary adapters (`FastAPI`, `HTTPX`, stateless `mcp` v2, optional `LangGraph`), and a companion CLI/audit/skills developer package ([`packages/kest-devtools`](../../packages/kest-devtools/) providing `kest` and copy-installed customer skills under `packages/kest-devtools/skills/`). It requires no Kest-operated live control-plane server: organizations sign declarative Agent Manifests, Tool Registries, and Cedar policies in CI/Git, deploy them as immutable bundles verified locally at deployment, and prove every enforcement decision offline from a tamper-evident per-session ledger.

---

## The Problem

Enterprise teams deploying autonomous agents in regulated or privileged workflows—such as multi-client **Research Agents** handling competing deal workspaces and **DevSecOps Agents** handling secrets, CI/CD, and cloud/IAM mutations—face five failure modes that static tool allowlists, passive observability logs, and legacy Kest `v0.3`/`v0.4` do not prevent:

1.  **Stateless permissions cannot stop stateful prompt-injection chains:** Static allowlists check whether an agent is *ever* allowed to call `read_email`, `crm_search`, `http_get`, or `grant_iam_role`. Under indirect prompt injection, a benign agent reads untrusted external text during normal operation and is steered into either:
    *   **Exfiltration (Lethal Trifecta):** Combining untrusted input + sensitive data + any egress channel (including implicit sinks via declared tools classified `egress_class: "implicit_egress"`, such as `http_get` query strings, `web_search`, or outbound Markdown link/image renderers).
    *   **Confused-Deputy Integrity Attacks:** Combining untrusted input + privileged internal mutations (`grant_iam_role`, `rotate_prod_secret`, `merge_pr`) with zero external egress.
2.  **Conflict-of-interest boundaries break under multi-tenant tools and parallel fan-out:** In regulated research and advisory teams, once a run reads `Client_A` data, it must not read competing `Client_B` data or mix zones (Chinese Wall / Brewer-Nash isolation). Multi-tenant tools (`crm_search`, SQL, RAG) often reveal the tenant only in the response payload, and concurrent sub-agent fan-outs (`asyncio.gather` / LangGraph `Send()`) can race into competing zones simultaneously if state is tracked only in stateless wire tokens.
3.  **Sub-agents and cross-service hops launder taint and spoof identity:** Without bidirectional propagation and cryptographic identity binding, a restricted or tainted parent can spawn a more privileged sub-agent, have a clean parent delegate untrusted reading to a sub-agent that returns raw poisoned text upward, replay an earlier clean wire token (`T0`) after reading untrusted data, or impersonate another `agent_id` across service boundaries.
4.  **Legacy Kest `v0.3`/`v0.4` failed on both security and architecture:** Auditing [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1) exposed seven security defects (`SEC-01`..`SEC-07`, cataloged in [`docs/redesign/KEST-V2-REQUIREMENTS.md`](../redesign/KEST-V2-REQUIREMENTS.md) and [`docs/redesign/ACTOR-CRITIC-LOG.md`](../redesign/ACTOR-CRITIC-LOG.md)):
    *   `SEC-01` unenforced enterprise/platform/app policy tiers;
    *   `SEC-02` incomplete policy cache keys omitting taints, origin, and scope;
    *   `SEC-03` unsigned identity claims in mutable W3C Baggage;
    *   `SEC-04` raw Bearer JWTs in Baggage with unverified decode fallback;
    *   `SEC-05` unconstrained taint removal and self-attested trust overrides;
    *   `SEC-06` fail-open Passport deserialization and skipped signature checks; and
    *   `SEC-07` pre-execution signing with empty payload hashes and duplicated `entry_id`s.
    *   In addition, `v0.3`/`v0.4` suffered two architectural bottlenecks: a 4 KB W3C Baggage scaling cliff and multi-threaded Rust-Python FFI/GIL contention caused by cross-FFI callbacks and blocking I/O inside Rust.
5.  **Enterprise adoption stalls without safe rollout and onboarding paths:** Teams evaluating a security SDK cannot enable hard blocking onto live production agents immediately without a time-bounded, org-signed observe-only (`shadow` -> `enforce`) rollout path, cannot leave DevSecOps engineers with zero break-glass human-approval path for legitimate emergencies, and cannot rely on manual tool-by-tool wrapping without deterministic boundary tests catching unwrapped egress calls.

---

## Goals

Two internal milestones define success for `v2.0.0` (`v2.0` refers to the `v2.0.0` release; Milestone 1 freezes the core engine/SDK/CLI/2 E2E suites/`kest-ledger-analyze`; Milestone 2 builds and validates `kest-policy-draft` and `kest-app-integrate` end-to-end against frozen Milestone 1 APIs before tagging public `v2.0.0`):

*   **Eliminate All Verified Legacy Flaws (`SEC-01`..`SEC-07`):** Zero global mutable runtime state, zero cross-FFI callbacks, zero I/O crates in `crates/kest-kernel`, fail-closed signature/parsing verification, distinct JWS `typ` headers, and canonical JCS versioning in `v2.0.0`.
*   **Stateful Contextual Policy Enforcement:** Enforce both **Split Lethal Trifecta** (Exfiltration Guard covering explicit and implicit egress tools, plus Confused-Deputy Integrity Guard) and **Two-Phase Chinese Wall** (pre-call tenant scoping primary + bounded synchronous `ToolResponseInspect` before LLM delivery, locking the session on post-response violation to prevent 1-bit binary-search oracle probing).
*   **Atomic Anti-Race & Anti-Rollback State:** Prevent parallel Chinese Wall fan-out races, clean-token (`T0`) rollback replays, and ephemeral-pod `bundle_epoch` rollbacks within the boundary of a shared `SessionStateStore` (single-host `SQLite WAL` reference store `kest.db` in `v2.0`; caller-supplied networked drivers implementing the `SessionStateStore` + `LineageStore` traits for multi-pod/cross-service deployments), paired with conflict-only lattice updates and propagated epoch watermarks.
*   **Org-Signed Declarative Agent Manifests & Anti-Spoofing:** Verify static agent agency ceilings (`allowed_tools`, `allowed_zones`, `allowed_egress_classes`, `allowed_mutation_classes`, `allow_ephemeral_children`, `max_depth`) and org-level `coi_groups` + `tool_registry` locally with zero Kest control-plane server. Bind caller identity via short-lived workload `EdDSA` / `ES256` Proof-of-Possession (PoP) keys pinned in the Manifest behind an `IdentityVerifier` trait (`±60s` clock-skew bounds).
*   **Bidirectional Sub-Agent Propagation:**
    *   Narrow capabilities downward (`parent ∩ child` on finite capability sets, bundle-global `coi_groups`, blocking unregistered ephemeral children unless explicitly allowed with bounded depth).
    *   Keep session taint monotonic (irreversible) in `v2.0`, permitting low-risk tainted actions via org Cedar `permit` rules.
    *   Restrict clean-parent extraction to quarantined no-egress sub-agents returning a closed Kest `QuarantineSchema` subset (no unconstrained strings; bounded scalars/enums/anchored regex IDs; per-session return count and byte caps), tracking child reads in per-scope taints so valid quarantined returns keep the parent scope clean while propagating conflict zones upward.
*   **Enterprise Rollout & Break-Glass Governance:**
    *   Support org-signed, time-bounded `enforcement_mode: shadow | enforce` (`shadow_expires_at`, tracking accessed zones in `observed_zones`, logging `SHADOW_WOULD_DENY`, ignoring env-var overrides, failing closed on expiry).
    *   Accept host-supplied single-use human-approval receipts (`application/kest-approval+jws` verified against `TrustBundle.approval_signers`, bound to `(session_id, agent_id, tool_id, args_sha256, exp, jti)`), incapable of overriding Manifest ceilings, Chinese Wall conflicts, or crypto/epoch/rollback checks.
*   **Tamper-Evident Audit & SRE Debuggability:** Persist per-session hash-chained DAG ledger records with write-ahead `INTENT` durability before external side effects, lease-aware `INDETERMINATE` crash recovery, write-time payload-free allowlists (SHA-256 digests only, zero untrusted free-text canary leakage), structured OpenTelemetry denial codes, and offline `kest verify --json` / `kest explain --json`.
*   **Behavior-Driven Verification (Outside-In TDD) & Adoption Tooling:** Pass all **32 offline deterministic Given-When-Then behavior scenarios (`UJ-DEV-01`..`UJ-AUD-04`)** documented in [`docs/designs/kest-v2-user-journeys.md`](./kest-v2-user-journeys.md)—asserting all 5 surfaces (LLM output, caller error, OTel code, ledger state, external side-effect count `== 0`)—plus Research & DevSecOps starter templates and 3 customer-installable skills (`kest-ledger-analyze`, `kest-policy-draft`, and `kest-app-integrate` with a 3-tier audit: static, runtime tripwire, and human Tier-3 tool-classification review).

---

## Non-Goals

The following capabilities are out of scope for `v2.0.0`:

*   **No Kest-Operated Control-Plane Server or Web UI:** No centralized live Agent Registry server, admin dashboard, or interactive Slack/web approval bot (host applications supply signed approval receipts).
*   **No Local Developer IDE Patching or Dual-PEP Hooks:** No `kest init` rewriting `.mcp.json`/`.claude/settings.json`/`.agents/hooks.json`, no local hook/proxy FIFO bridges, no local TTY `kest approve`, and no `npx -y` auto-fetching or local MCP launcher pinning.
*   **No Secret Vaults, Artifact Handle Stores, or OS Sandboxing:** No `HandleVault`, `op://`/OS keyring hydration, pass-by-reference Artifact Handles / terminal synthesis workers, or container/microVM sandboxing (`kest-sandbox`).
*   **No Built-In DLP Scanners or Cross-Session DB Tracking:** No regex/ML PII content classifiers, no partial-stream pass-through on multi-tenant responses, and no cross-session Chinese Wall tracking across external databases or Slack channels.
*   **Deferred to `v2.1+` / `v2.2+`:** TypeScript (N-API) and Go SDKs, standalone cross-compiled `crates/kest-cli` binary, Redis/WORM store drivers (PostgreSQL `PostgresCoalescedStore` implemented in `v2.2` Spec 1; see [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)), cross-service MCP `Kest-Approval`/`Kest-Receipt` wire changes (`v2.2` Spec 2), SPIFFE X.509-SVID mTLS/PoP and OIDC STS adapters (behind `IdentityVerifier` trait), `biscuit-auth` offline multi-org delegation, in-place taint declassification receipts, OPA/Rego parity, Envoy `ext_authz`/`ext_proc` gateway, and external Rekor/RFC 3161 transparency anchoring.

---

## Open Questions

None. Scoping resolved all three architectural questions prior to drafting (see [`concepts_brief.md`](../../concepts_brief.md)):

*   **Resolved Q1 (JWS Canonicalization):** Mandatory RFC 8785 JCS canonicalization on every Kest JWS payload (enforced on both signing and verification inside `crates/kest-kernel`).
*   **Resolved Q2 (Invariants vs. Cedar):** Evaluate protocol/crypto checks (`Stage 1A`) and all 7 Kest authorization invariants (`Stage 1B`, `invariants.rs`) directly in pure Rust with deterministic precedence ahead of the org's Cedar `PolicySet` (`Stage 2`), ensuring org `.cedar` rules handle only org authorization policies and cannot weaken or spoof kernel invariants.
*   **Resolved Q3 (Reference SQLite WAL Layout):** Single SQLite WAL database file (`kest.db`) with separate tables for `SessionStateStore` and `LineageStore`, executing `CoalescedCommitCoordinator` (conflict-only lattice reservation + consumed `jti`s + write-ahead `INTENT` append) inside one atomic `BEGIN IMMEDIATE` transaction while preserving independent `CommitCoordinator`, `SessionStateStore`, and `LineageStore` Python protocols for `v2.1+` split-store drivers.

---

## Critical User Journeys (CUJs)

The complete 32-scenario Given-When-Then behavior catalog driving Outside-In TDD lives in [`docs/designs/kest-v2-user-journeys.md`](./kest-v2-user-journeys.md). The five flagship journeys below summarize the end-to-end behavior `v2.0.0` must satisfy:

### CUJ 1: Local POC, App Integration & Unwrapped-Tool Detection (`UJ-DEV-01`..`UJ-DEV-05`)

*   **Given**: A developer evaluating Kest locally (or wiring an existing Python FastAPI/HTTPX/LangGraph/MCP v2 repo) using Research/DevSecOps starter templates, `kest dev-keygen`, and `kest-app-integrate` with a human-supplied tool classification table.
*   **When**: They wrap framework dispatchers (`FastMCP` router, `ToolNode`, `KestAsyncTransport`), run the repo's `pytest` suite with Kest's runtime egress tripwire (`pytest -p kest_devtools.audit.runtime_tripwire` / `kest audit runtime`), and test both an unwrapped `urllib`/`subprocess` leak and policy-bypass shortcuts (wildcards, `except: pass`, per-call `uuid4()` session resets).
*   **Then**: `kest audit static` flags unwrapped framework dispatchers and static policy-bypass shortcuts, while `kest audit runtime` traps executed Python/HTTPX/socket/subprocess egress calls lacking an active permit (`EXECUTION_PERMIT_MISSING` with file and line); once fixed, local E2E blocks untrusted exfiltration/mutations with `side_effects == 0`, returns opaque `CAPABILITY_UNAVAILABLE` to the LLM, and surfaces typed `KestDeniedError(code, entry_id, trace_id)` to the host app.

### CUJ 2: Org-Signed `shadow` -> `enforce` Rollout, Revocation & Approval Governance (`UJ-SEC-01`..`UJ-SEC-06`)

*   **Given**: A security team signing `TrustBundle`, Tool Registry, Agent Manifests, and Cedar policies in CI with zero Kest control-plane server.
*   **When**: They roll out an agent in org-signed time-bounded `shadow` mode (`shadow_expires_at`), review an unsigned `kest-policy-draft` PR via `kest policy check` + `kest-policy-diff.json`, upgrade `bundle_epoch` mid-flight, revoke a compromised workload key on ephemeral pods, or submit a host-signed `application/kest-approval+jws` break-glass receipt.
*   **Then**:
    *   `shadow` mode tracks all accessed zones in `observed_zones`, logs `SHADOW_WOULD_DENY`, ignores env-var overrides, and fails closed upon expiry (`SHADOW_WINDOW_EXPIRED`, locking sessions with conflicting `observed_zones`).
    *   Golden fixture regressions block PR merge.
    *   `BundleRing` digest pinning keeps non-revoked in-flight `N-1` sessions stable on rolled pods (supplied `[current, previous?]` bundles during rollout) while `revocation_epoch` bumps evict stale bundles and block stale pods once observed.
    *   Single-use approval receipts pass once for exact Cedar-permitted args and fail closed on replay, arg drift, untrusted signer, or attempts to override Manifest ceilings or Chinese Wall invariants (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`).

### CUJ 3: Enterprise Research Agent — Lethal Trifecta, Two-Phase Chinese Wall & Sub-Agent Quarantine (`UJ-RES-01`..`UJ-RES-09`)

*   **Given**: A multi-client Research Agent (`research-lead`) with Turn-1 static tool freeze (preserving provider KV prompt caches) serving `Client_A` and `Client_B` workspaces across sequential sessions and parallel LangGraph `Send()` / `asyncio.gather` fan-outs.
*   **When**: Prompt-injected email/web text attempts exfiltration via explicit or declared `implicit_egress` tools (`send_email`, `http_get` query params, declared Markdown image/link render tools), a multi-tenant search returns `Client_B` or untagged/oversized data while `Client_A` is locked, two concurrent siblings race into `Client_A` and `Client_B`, a parent spawns a privileged or unregistered sub-agent, or a sub-agent returns raw untrusted text upward vs. closed `QuarantineSchema` fields.
*   **Then**:
    *   Separate sessions isolate `Client_A` and `Client_B`; exfiltration fails closed (`LETHAL_TRIFECTA_BLOCK`).
    *   Phase 2 drops `Client_B`/untagged/oversized responses with `0` bytes reaching the LLM and immediately locks the session against 1-bit oracle probing (`POST_RESPONSE_ZONE_VIOLATION`).
    *   Parallel fan-out allows at most one conflict-zone winner (`CHINESE_WALL_CONFLICT`), while compatible non-conflicting siblings commit consecutive ledger sequence entries and merge taints without cascading CAS retries.
    *   Downward `parent ∩ child` narrows capabilities without dropping org `coi_groups`; raw upward returns merge child scope taints and zones into the parent (or block with `UPWARD_TAINT_REJECTED` when `require_quarantined_return == true` or quarantine caps are exceeded), while valid no-egress quarantined returns keep the parent scope free of child `untrusted_input` taint while preserving `coi_locks` and `observed_zones`.

### CUJ 4: Enterprise DevSecOps Agent — Confused-Deputy, Anti-Spoofing, Transport Bypasses & Crash Recovery (`UJ-OPS-01`..`UJ-OPS-08`)

*   **Given**: A DevSecOps Agent (`secops-triage`) with access to logs, secrets, CI/CD, and cloud/IAM mutation tools across FastAPI, HTTPX, and stateless MCP v2 boundaries.
*   **When**: A poisoned PR comment attempts `grant_iam_role`/`rotate_prod_secret` (zero egress), a human SRE approves an emergency `restart_service(prod-api)` via signed receipt, a rogue caller spoofs `agent_id` or replays clean token `T0`, an upstream returns an HTTP `302` redirect to `169.254.169.254` or sends mismatched/missing/batched MCP v2 `Mcp-Method`/`Mcp-Name` requests, or `SessionStateStore`/`LineageStore` fails or a pod crashes after `INTENT`.
*   **Then**:
    *   Unapproved tainted mutations fail closed (`CONFUSED_DEPUTY_BLOCK`), while the exact SRE-approved call runs once and leaves the session tainted.
    *   Forged PoP, expired manifests, skew `> 60s`, `T0` replay (`consumed_jtis` or scope-lineage downgrade against shared `SessionStateStore`), automatic HTTP `302` redirect following (`0` side effects to the redirect target), and MCP smuggling all fail closed (`side_effects == 0`).
    *   Store outages block pre-dispatch without burning single-use approvals (`LEDGER_WRITE_FAILED`); resuming after an expired orphaned `INTENT` lease marks it `INDETERMINATE` and applies worst-case declared `(taints, zones)` (locking unlocked sessions if a crashed `two_phase` tool spans `>= 2` conflicting zones).

### CUJ 5: 3 AM Oncall Triage, False-Positive Recovery & Offline Compliance Audit (`UJ-AUD-01`..`UJ-AUD-04`)

*   **Given**: A production alert carrying `trace_id`, `kest.entry_id`, and structured denial code, plus completed SQLite WAL ledgers containing runs with adversarial prompt-injection canaries in tool arguments/errors.
*   **When**: An oncall engineer or `kest-ledger-analyze` runs `kest explain --json`, an auditor runs `kest verify --json` (including optional `--witness-ledger` cross-service peer ledgers) on intact vs. 1-byte-tampered/truncated ledgers, and a team resolves a legitimate false positive through `kest-policy-draft` + `kest policy check` + CI signing.
*   **Then**: `kest explain --json` pinpoints the exact causal turn and rule with zero canary or raw payload bytes present; `kest verify --json` detects 1-byte mutations or missing peer-linked `HandoffIn` tail entries; and the signed policy update unblocks the legitimate call while keeping every golden attack fixture blocked.

---

## Technical Plan (Architecture)

### 1. System Topology & Trust Boundaries

Kest v2 separates deterministic policy and cryptography (`crates/kest-kernel`) from host I/O, storage, and transport shims (`packages/kest-runtime`) and optional developer/audit tooling (`packages/kest-devtools`). No network crate, filesystem call, or wall-clock read exists inside `crates/kest-kernel`.

```text
+-----------------------------------------------------------------------------+
| Host Agent Application (FastAPI / LangGraph / MCP v2 Client / Server)       |
|  - Turn-1 static tool freeze (optional SDK helper, preserves KV cache)      |
|  - Dispatcher wrappers: FastMCP router | LangGraph ToolNode | HTTPX Client  |
+--------------------------------------+--------------------------------------+
                                       | async with kest.guard(...)
                                       v
+-----------------------------------------------------------------------------+
| packages/kest-runtime (Minimal Python >= 3.11 Production SDK & I/O Boundary)|
|  - KestRuntime (2-slot BundleRing, bound agent_id + workload/ledger signers)|
|  - ExecutionPermit (3-state: Issued -> Dispatching -> Retired, contextvars) |
|  - CommitCoordinator (CoalescedCommitCoordinator; protocols for v2.1+)      |
|  - Adapters: KestAsyncTransport (follow_redirects=False, pinned-IP SSRF)    |
|              MCP v2 Adapter (required Mcp-Method/Name + no batch smuggling) |
|              FastAPI KestMiddleware | LangGraph ToolNode + Lineage.merge    |
|  - Traits:   SessionStateStore | LineageStore | IdentityVerifier            |
+--------------------+----------------------------------+---------------------+
                     | PyO3 (GIL released, frozen       | Coalesced BEGIN IMMEDIATE
                     | #[pyclass], zero CLI/audit code) | (single-host kest.db)
                     v                                  v
+--------------------------------------+  +-----------------------------------+
| crates/kest-py (Thin Maturin cdylib) |  | Reference Single-Host SQLite WAL  |
|  - pyo3 >= 0.30.1, maturin >= 1.14   |  | (kest.db — Separate Tables):      |
|  - Single abi3-py311 wheel (3.11-15) |  |  - Mutable: session_state,        |
+--------------------+-----------------+  |    consumed_jtis, epoch_watermarks|
                     | pure Rust rlib     |    inflight_intents (+leases)     |
                     v                    |  - Append-Only (ABORT triggers):  |
+--------------------------------------+  |    ledger_entries (INTENT/OUTCOME/|
| crates/kest-kernel (Zero I/O rlib)   |  |    DENY/SHADOW_WOULD_DENY/INDET.) |
|  Stage 1A (Pure Rust Protocol/Crypto)|  +-----------------------------------+
|   - EdDSA (ed25519-dalek v3) & ES256 |
|   - TTL, ±60s skew, epoch watermarks |  +-----------------------------------+
|   - PoP+aud, T0 state_version/jti    |  | packages/kest-devtools            |
|   - Draft 2020-12 QuarantineSchema   |  | (CLI, Audit & Skills):          |
|  Stage 1B (Pure Rust Invariants):    |  |  - CLI: kest verify/explain/audit |
|   - invariants.rs (7 invariants,     |  |  - Opt-in pytest -p tripwire      |
|     deterministic priority order)    |  |  - Starter templates + ruff reuse |
|  Stage 2 (Org Cedar 4.15.0):         |  |  - skills/: kest-ledger-analyze,  |
|   - Org permit/forbid policies only  |  |    kest-policy-draft,             |
+--------------------------------------+  |    kest-app-integrate (<12KB)     |
                                          +-----------------------------------+
```

**Crate & Workspace Separation Rules:**
*   `crates/kest-kernel` (`rlib` only, zero `pyo3`, zero `tokio`/`reqwest`/`rusqlite`, enforced by `cargo tree -p kest-kernel` CI crate denylist and `crates/kest-kernel/clippy.toml` `disallowed-methods`/`disallowed-types` banning `std::fs`/`std::net`/`std::process`/`std::time::SystemTime::now` so `cargo test -p kest-kernel` links across all platforms without `libpython`).
*   `crates/kest-py` (`cdylib`, `pyo3 >= 0.30.1`, `maturin >= 1.14,<2.0`) omits the deprecated `pyo3/extension-module` Cargo feature because `maturin >= 1.14,<2.0` sets `PYO3_BUILD_EXTENSION_MODULE=1` automatically during wheel builds. CI builds a single `abi3-py311` wheel supporting CPython `3.11`–`3.15` (deferring a separate `abi3t-py315` free-threaded build matrix until free-threaded contention is demonstrated); `crates/kest-py` contains pure FFI bindings while runtime `ExecutionPermit` lifecycle checks reside in `packages/kest-runtime` over kernel-returned `ExecutionPermitSpec`.
*   `packages/kest-runtime` stays a minimal production SDK standardizing on `httpx` (dropping v0.3's `aiohttp`/`requests`), keeps `langgraph` as an optional extra, requires `pydantic >= 2.14` for Python 3.15 compatibility, and excludes all CLI, starter template, static AST audit, and `pytest11` entry-point code.
*   `packages/kest-devtools` hosts the secondary `kest` CLI (`[project.scripts]`), Research/DevSecOps starter templates, `kest policy check`, `kest audit static` (reusing `ruff` + `kest-kernel` validation), and the opt-in `pytest` runtime egress tripwire (`pytest -p kest_devtools.audit.runtime_tripwire`—never auto-loaded via global `pytest11` in production `packages/kest-runtime`).

### 2. Cryptographic Envelopes, Mandatory JCS & `TrustBundle`

Per **Resolved Q1**, **every Kest JWS payload MUST be RFC 8785 JCS-canonical**. On signing, `crates/kest-kernel` JCS-canonicalizes payloads before base64url encoding. On verification, `crates/kest-kernel` verifies the compact RFC 7515 JWS signature (`EdDSA` or `ES256`), decodes the UTF-8 payload, re-canonicalizes it via JCS, and rejects any non-identical byte sequence (`NON_CANONICAL_PAYLOAD`).

#### Disjoint `TrustBundle` Key Roles

```json
{
  "schema_version": "2.0",
  "bundle_id": "org-prod-2026-12",
  "manifest_signers": [{ "kid": "org-m-2026q4", "alg": "EdDSA", "jwk": { "..." : "..." }, "not_after": 1798761600 }],
  "policy_signers":   [{ "kid": "org-p-2026q4", "alg": "EdDSA", "jwk": { "..." : "..." }, "not_after": 1798761600 }],
  "approval_signers": [{ "kid": "sre-a-2026q4", "alg": "ES256", "jwk": { "..." : "..." }, "not_after": 1798761600 }],
  "ledger_verifiers": [{ "kid": "svc-secops-l-2026q4", "issuer_id": "secops-triage", "alg": "EdDSA", "jwk": { "..." : "..." }, "not_after": 1798761600 }]
}
```

Key IDs (`kid`) are domain-separated by role; a key in `ledger_verifiers` or an agent's PoP key can never verify a Manifest, Policy, or Approval receipt. Multiple active `kid`s per role support overlap windows during rotation, and `ledger_verifiers` keys are scoped per service/workload `issuer_id` (rather than sharing one org-wide private key across every agent pod, preventing lateral ledger forgery across pods).

#### Distinct JWS `typ` Headers (Preventing Cross-Type Replay)

| JWS `typ` Header | Signer Role | Purpose & Key Claims |
| :--- | :--- | :--- |
| `application/kest-manifest+jws` | `manifest_signers` | Org-signed Agent Manifest (`schema_version: "2.0"`) + `tool_registry` + `coi_groups` + `quarantine_schemas`, `bundle_epoch`, `revocation_epoch`, `exp`, per-agent static ceilings, `enforcement_mode` (`shadow`\|`enforce`), `shadow_expires_at`, pinned workload public keys (`EdDSA`/`ES256`). Must match `policy+jws` `(bundle_epoch, revocation_epoch)` at bundle load. |
| `application/kest-policy+jws` | `policy_signers` | Org-signed policy bundle (`schema_version: "2.0"`, `bundle_epoch`, `revocation_epoch`, `exp`, `cedar_schema_sha256`, `cedar_policies`). Must match `manifest+jws` epochs at bundle load (`BUNDLE_ROLLBACK_DETECTED` on mismatch). |
| `application/kest-pop+jws` | Agent workload private key (short-lived PoP) | Proves `agent_id` possession per hop (`schema_version: "2.0"`, `kid`, `agent_id`, `aud`, `manifest_digest`, `request_sha256`, `iat`, `exp`, `jti`; valid when `iat <= now_utc + 60` and `now_utc <= exp + 60`). HTTP `request_sha256 = JCS({"method","origin","path_query","body_sha256"})`; MCP v2 `tools/call` hashes `JCS({"method","target":tool_id,"params":args})`; other MCP v2 methods hash `JCS({"method","target":params.uri ?? params.name ?? "","params":params ?? {}})`. |
| `application/kest-lineage+jws` | Host runtime workload key (`issuer_agent_id` + `kid` lookup) | Bounded wire header (`Kest-Lineage`, `<= 2 KB` max): `schema_version: "2.0"`, `kid`, `issuer_agent_id`, `subject_agent_id` (chartered child or `"ephemeral:<parent_agent_id>:<scope_id>"`), `scope_id`, `parent_scope_id`, `session_id`, `parent_entry_id`, `tip_hash`, `state_version`, `bundle_epoch`, `revocation_epoch`, `effective_limits` (`{ "manifest_digest", "lineage_chain": [agent_id...], "narrowed_bounds": { "allowed_tools", "allowed_zones", "allowed_egress_classes", "allowed_mutation_classes", "allowed_quarantine_schemas" } | null, "require_quarantined_return", "enforcement_mode", "allow_ephemeral_children", "remaining_depth" }`), `taints`, `coi_locks` (`{ coi_group: locked_zone_id }`), `depth`, `iat`, `exp`. (`observed_zones` stays solely in `SessionStateStore`, never on the wire.) |
| `application/kest-entry+jws` | Service-scoped host ledger signer (`ledger_verifiers`) | Append-only ledger record (`INTENT`, `OUTCOME`, `DENY`, `SHADOW_WOULD_DENY`, `INDETERMINATE`) carrying `schema_version: "2.0"`, `kid`, `issuer_id`, `entry_id`, `parent_hashes`, `session_id`, `seq`, `payload_sha256`, closed-enum `denial_code`, static `tool_id`, `matched_cedar_rule_ids` (zero raw payload text). |
| `application/kest-approval+jws` | `approval_signers` | Host-supplied single-use break-glass approval (`schema_version: "2.0"`) bound to `(session_id, agent_id, tool_id, args_sha256, exp, jti)` where `args_sha256 = sha256(JCS(args))` and recommended max TTL is `<= 900s` (`now_utc > exp` -> `MANIFEST_EXPIRED`; binding field mismatch -> `APPROVAL_ARGS_MISMATCH`). |
| `application/kest-segment-meta+jws` | Service-scoped host ledger signer (`ledger_verifiers`) | Signed sealed-segment metadata (`JWS_TYP_SEGMENT_META`, 16-field `SegmentMetaClaims`, `schema_version: "1.0"`) chaining Whole-DB Generation Rotation segments via `prev_segment_sha256` and canonical `merkle_entries_digest` (see [`sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md)). |
| `application/kest-receipt+jws` | MCP server workload key (`manifest.agents[remote_aud].identities`) | Compact signed MCP return receipt (`JWS_TYP_RECEIPT`, 24-field `ReceiptClaims`, `schema_version: "2.3"`, `<= 4_096` bytes, `exp = iat + 300`) attached in `CallToolResult._meta["Kest-Receipt"]` so calling agents fold server-observed zones/taints and cross-link `witnessed_peer` audit digests (see [`v2.3-stateless-mcp-wire-protocol.md`](./v2.3-stateless-mcp-wire-protocol.md)). |

> **Per-artifact `schema_version` & `DenialCode`:** Ledger entries (`application/kest-entry+jws`) and legacy bundles stay `"2.0"`, `SegmentMetaClaims` stays `"1.0"`, and `v2.3` (Spec 2) manifests/approvals/receipts using `store_mode`, `remote_aud`, `target_aud`, or `Kest-Receipt` use `"2.3"`. `DenialCode` defines **33** closed variants (adding `RECEIPT_MISSING`, `RECEIPT_VERIFICATION_FAILED`, and `STATELESS_STORE_REQUIRED` in `v2.3`).

### 3. Finite-Lattice Agent Manifest & Exact Narrowing Algebra

To make downward sub-agent narrowing (`parent ∩ child`) exact, commutative, and compact, static agency ceilings use closed finite sets while org-level conflict rules, tools, and quarantine schemas live at the bundle root:

```json
{
  "schema_version": "2.0",
  "bundle_epoch": 12,
  "revocation_epoch": 10,
  "exp": 1798000000,
  "coi_groups": {
    "clients": ["Client_A", "Client_B", "Client_C"]
  },
  "quarantine_schemas": {
    "email_summary_v1": {
      "type": "object",
      "additionalProperties": false,
      "required": ["sender_domain", "urgency", "item_count"],
      "properties": {
        "sender_domain": { "type": "string", "pattern": "^[a-z0-9.-]{1,60}$" },
        "urgency":       { "type": "string", "enum": ["low", "normal", "high"] },
        "item_count":    { "type": "integer", "minimum": 0, "maximum": 100 }
      }
    }
  },
  "tool_registry": {
    "read_email":      { "sensitivity": "public",    "adds_taints": ["untrusted_input"], "egress_class": "none",            "mutation_class": "none",                "zone_mode": { "kind": "none" } },
    "crm_search":      { "sensitivity": "sensitive", "adds_taints": ["sensitive_data"],  "egress_class": "none",            "mutation_class": "none",                "zone_mode": { "kind": "two_phase", "request_arg_pointer": "/account_id", "require_precall_scope": true, "pointer": "/records/*/account_id", "zone_map": { "client_a_001": "Client_A", "client_b_001": "Client_B" }, "max_response_bytes": 1048576 } },
    "render_markdown": { "sensitivity": "public",    "adds_taints": [],                  "egress_class": "implicit_egress", "mutation_class": "none",                "zone_mode": { "kind": "static", "zone": "Client_A" } },
    "http_get":        { "sensitivity": "public",    "adds_taints": ["untrusted_input"], "egress_class": "implicit_egress", "mutation_class": "none",                "allow_private_egress": false, "max_response_bytes": 1048576, "zone_mode": { "kind": "none" } },
    "restart_service": { "sensitivity": "internal",  "adds_taints": [],                  "egress_class": "none",            "mutation_class": "privileged_mutation", "zone_mode": { "kind": "none" } }
  },
  "agents": {
    "research-lead": {
      "identities": [{ "kid": "research-lead-k1", "alg": "EdDSA", "jwk": { "..." : "..." }, "not_after": 1798761600 }],
      "enforcement_mode": "enforce",
      "shadow_expires_at": null,
      "allowed_tools": ["read_email", "crm_search", "render_markdown", "http_get"],
      "allowed_zones": ["Client_A", "Client_B"],
      "allowed_egress_classes": ["none", "implicit_egress"],
      "allowed_mutation_classes": ["none"],
      "allowed_quarantine_schemas": ["email_summary_v1"],
      "require_quarantined_return": false,
      "allow_ephemeral_children": false,
      "max_depth": 1,
      "max_quarantined_returns_per_session": 8,
      "max_quarantined_return_bytes": 4096
    }
  }
}
```

**Exact Narrowing Algebra & Authority Rules (`effective_child = meet(parent_effective, child_declared)`):**
*   `allowed_tools`, `allowed_zones`, `allowed_egress_classes`, `allowed_mutation_classes`, `allowed_quarantine_schemas`: finite set intersection (`∩`); unexpanded `*` wildcards are rejected at bundle load time. Listing a tool in `allowed_tools` only establishes its ceiling—execution still requires a matching org Cedar `permit` rule (`CEDAR_DEFAULT_DENY` otherwise).
*   `allow_ephemeral_children`: logical AND (`&&`); when `true` and `remaining_depth > 0`, an unregistered ephemeral child inherits `parent_effective` narrowed by caller-supplied bounds with `remaining_depth - 1` and `allow_ephemeral_children = false`, restricted to in-process execution.
*   `max_depth`: `min(parent.remaining_depth - 1, child.max_depth)`; fails closed (`MAX_DEPTH_EXCEEDED`) if `parent.remaining_depth == 0`.
*   `enforcement_mode`: lattice narrowing where `enforce` dominates `shadow` across child spawns.
*   `coi_groups`, `tool_registry`, and `quarantine_schemas`: bundle-global (never intersected per agent).
*   **Wildcard Path Grammar (`two_phase.pointer`):** Uses RFC 6901 JSON Pointer reference tokens plus an explicit single `*` array fan-out segment (matching every element of a JSON array) to collect zero or more values from response payloads.

### 4. Kernel Evaluation Pipeline: Pure-Rust Invariants & Org Cedar

Per **Resolved Q2**, `crates/kest-kernel` loads each verified `(Manifest, Policy)` pair into an immutable `Arc<CompiledBundle>`, retained in a 2-slot `BundleRing` (`{current, previous}`) inside `KestRuntime` so non-revoked active sessions pinned to epoch `N-1` finish on upgraded epoch `N` pods while `revocation_epoch` bumps evict `previous` immediately. At bundle load time, the kernel:
1.  Verifies `(manifest.bundle_epoch, manifest.revocation_epoch) == (policy.bundle_epoch, policy.revocation_epoch)` (`BUNDLE_ROLLBACK_DETECTED` on mismatch).
2.  Parses and validates the org's `.cedar` policy bundle statically against Kest's lean `namespace Kest` Cedar schema, reserving Stage 1B pure-Rust enforcement exclusively for the 7 Kest invariants so org rules cannot weaken or spoof them.

#### Pure-Data Event API (`crates/kest-kernel`)

`CompiledBundle::evaluate(now_utc, session_snapshot, event, verified_proofs) -> KernelEffect` is purely functional (never assigns `seq` or signs final `application/kest-entry+jws` records before commit ordering) and supports five explicit events:
1.  `ToolCall`: Resolves `ZoneMode` (`None`, `Static(zone)`, or `TwoPhase.request_arg_pointer` pre-call check; if `require_precall_scope == true` and `request_arg_pointer` is missing or its value is unmapped in `zone_map`, maps target zone to undeclared and fails with `MANIFEST_CEILING_EXCEEDED`), runs Stage 1A + Stage 1B pure-Rust invariant gates + Stage 2 org Cedar evaluation over `scope_taints[scope_id]`, and emits `KernelDecision` + unsigned `IntentDraft` + `ExecutionPermitSpec` (forbidding conflicting pre-scoped multi-tenant calls with `CHINESE_WALL_CONFLICT` and `side_effects == 0` before dispatch).
2.  `ToolResponseInspect`: Phase-2 synchronous post-response zone extraction (`two_phase` tools) before LLM delivery. Zero-element arrays (`[]`) pass only when pre-call scoping (`request_arg_pointer`) bounded the query; **any returned array/record item** carrying a missing, `null`, or unmapped zone field fails closed with `UNTAGGED_MULTITENANT_RESPONSE` + `lock_session = true` even when pre-call scoped. Both `UNTAGGED_MULTITENANT_RESPONSE` and `RESPONSE_SIZE_EXCEEDED` always fail closed (`0` bytes to LLM) in both `shadow` and `enforce` modes. Heterogeneous multi-zone arrays or zone conflicts in `enforce` mode emit `POST_RESPONSE_ZONE_VIOLATION` + `lock_session = true`, while `shadow` mode emits `SHADOW_WOULD_DENY`, records all accessed zones into `observed_zones`, and does not lock.
3.  `HandoffOut`: Downward sub-agent spawn check (`parent ∩ child`, ephemeral gate, depth decrement, `<= 2 KB` wire budget) assigning child `scope_id` alongside `parent_scope_id`, computing `parent_effective ∩ child_declared` (or `ephemeral_bounds`), appending `subject_agent_id` to `effective_limits.lineage_chain` (attaching `narrowed_bounds` only when caller-supplied/ephemeral narrowing applies), verifying exact signed JWS UTF-8 byte length against a `64`-hex `tip_hash` placeholder and expected post-commit `state_version` (`<= 2048` bytes using `signer_kid`, `signer_alg`, and fixed 64-byte IEEE P1363 base64url signature overhead `86` chars), and emitting canonical unsigned `lineage_claims_out_json`. Inside `BEGIN IMMEDIATE`, `CoalescedCommitCoordinator` first commits the `HandoffOut` `OUTCOME` ledger record, substitutes the exact committed `(tip_hash, state_version)`, signs via `sign_jws_jcs`, and verifies final `len <= 2048` before `COMMIT`.
4.  `HandoffIn`: `KestRuntime` extracts unverified `effective_limits.manifest_digest` strictly to select the matching slot in its 2-slot `BundleRing` (failing closed with `BUNDLE_ROLLBACK_DETECTED` if missing) and passes `local_charter_limits` from `current` into `matched_bundle.evaluate(...)`. Rust verifies incoming `Kest-Lineage` (verified against `issuer_agent_id`, checking `subject_agent_id` matches the receiving `local_agent_id`) + `Kest-PoP` (`±60s` skew, `aud` match, `bundle_epoch`/`revocation_epoch` check), intersects all chartered agents in `lineage_chain` (plus `narrowed_bounds` if present) with `local_charter_limits`, verifies `coi_locks` against org `coi_groups`, and flags `TOKEN_ROLLBACK_DETECTED` if incoming `('pop', pop.jti)` exists in `consumed_jtis` **or** incoming `Kest-Lineage` omits any taint committed at `<= lineage.state_version` in `scope_taints[lineage.scope_id]` or any ancestor scope along its `scope_parents` chain. When a parallel fan-out sibling (`L2`) minted at the turn fork lags behind `L1`'s `state_version`, `HandoffIn` merges post-fork `session_state` (`coi_locks` and `scope_taints` committed at `> lineage.state_version`) into `L2` and evaluates compatibility (re-running Stage 1B / Stage 2 only if merged scope taints or `coi_locks` conflict).
5.  `ResultReturn`: Upward child-to-parent return gate:
    *   Validates optional payload by compiling the org-signed standard JSON Schema Draft 2020-12 subset into Kest's closed Rust `QuarantineSchema` AST (`boolean`, `integer`/`number` with `minimum`/`maximum`, `enum`, anchored `pattern <= 64` chars without trivial wildcards, bounded `array <= 32`, `object` with `additionalProperties: false` & nesting depth `<= 4`—zero unconstrained strings; `$ref`/`oneOf`/`anyOf`/`allOf` rejected with `UNSAFE_QUARANTINE_SCHEMA`) plus per-session return count & byte caps (exceeded `max_quarantined_returns_per_session` or `max_quarantined_return_bytes` fails closed with `UPWARD_TAINT_REJECTED`).
    *   Quarantine taint exemption requires `child.effective_limits.allowed_egress_classes == ["none"]`; valid no-egress quarantined returns update session-global `coi_locks`, `observed_zones`, and `quarantined_returns` **without** merging child `scope_taints[child_scope]` upward into `scope_taints[parent_scope]`.
    *   Non-quarantined returns union child `scope_taints` and zones upward into `scope_taints[parent_scope]` unless the parent charter/handoff specifies `require_quarantined_return == true`, in which case tainted or schema-invalid upward returns fail closed with `UPWARD_TAINT_REJECTED`.

#### Stage 1 (Pure-Rust Protocol & Invariant Gate) vs. Stage 2 (Org Cedar PolicySet)

*   **Stage 1A (Pure-Rust Protocol & Crypto Gate):** JCS canonicalization, `EdDSA`/`ES256` signature & `typ` check, `±60s` clock skew, Manifest `exp`, `shadow_expires_at` expiry check (`SHADOW_WINDOW_EXPIRED`), `bundle_epoch`/`revocation_epoch` check (`BUNDLE_ROLLBACK_DETECTED`), `T0` `jti` / `state_version` rollback check (`TOKEN_ROLLBACK_DETECTED`), unclassified tool check (`TOOL_UNCLASSIFIED`), approval receipt signature/`args_sha256`/`jti`/binding check (`APPROVAL_SIGNER_UNTRUSTED`, `APPROVAL_ARGS_MISMATCH`, `APPROVAL_REPLAYED`, `MANIFEST_EXPIRED`), and `QuarantineSchema` validation (`UNSAFE_QUARANTINE_SCHEMA`, `UPWARD_TAINT_REJECTED`).
*   **Stage 1B (Pure-Rust Invariant Gate — `invariants.rs`):** Evaluates the 7 Kest authorization invariants in exact priority order (`SESSION_LOCKED > MANIFEST_CEILING_EXCEEDED > CHINESE_WALL_CONFLICT > SUBAGENT_UNCHARTERED > MAX_DEPTH_EXCEEDED > CONFUSED_DEPUTY_BLOCK > LETHAL_TRIFECTA_BLOCK`) directly in Rust ahead of org Cedar evaluation, recording audit rule ID `kest:invariant:<DENIAL_CODE>` in ledger metadata for `kest explain --json` parity:

| Invariant Code / Audit Rule ID | Invariant Enforced (Pure Rust Stage 1B — Never Overridable by Org Cedar `permit`) |
| :--- | :--- |
| `SESSION_LOCKED` (`kest:invariant:SESSION_LOCKED`) | Blocks all further events (`ToolCall`, `HandoffOut`, `HandoffIn`, `ResultReturn`) once `session.is_locked == true` (set on `POST_RESPONSE_ZONE_VIOLATION`, expired `shadow` with conflicting `observed_zones`, or ambiguous `two_phase` crash recovery). |
| `MANIFEST_CEILING_EXCEEDED` (`kest:invariant:MANIFEST_CEILING_EXCEEDED`) | Blocks any `ToolCall` whose `tool_id`, `egress_class`, `mutation_class`, or resolved `zone` falls outside `effective_limits` (`lineage_chain` intersection with optional `narrowed_bounds`). |
| `CHINESE_WALL_CONFLICT` (`kest:invariant:CHINESE_WALL_CONFLICT`) | Blocks entering or accessing any zone `z` belonging to a `coi_group` already locked to a different zone in `session.coi_locks` (applies even if `has_valid_approval == true`). |
| `SUBAGENT_UNCHARTERED` (`kest:invariant:SUBAGENT_UNCHARTERED`) | Blocks `HandoffOut` to an unregistered ephemeral child unless `effective_limits.allow_ephemeral_children == true`. |
| `MAX_DEPTH_EXCEEDED` (`kest:invariant:MAX_DEPTH_EXCEEDED`) | Blocks `HandoffOut` when `remaining_depth == 0`. |
| `CONFUSED_DEPUTY_BLOCK` (`kest:invariant:CONFUSED_DEPUTY_BLOCK`) | Blocks `ToolCall` when `scope_taints` contains `untrusted_input` and `mutation_class == "privileged_mutation"` without `has_valid_approval`. |
| `LETHAL_TRIFECTA_BLOCK` (`kest:invariant:LETHAL_TRIFECTA_BLOCK`) | Blocks `ToolCall` when `scope_taints` contains `untrusted_input` and `sensitive_data` and `egress_class != "none"`. |

*   **Stage 2 (Org Cedar `4.15.0` `PolicySet`):** Executes the org's signed `.cedar` `permit`/`forbid` authorization policies for `ToolCall` and `HandoffOut` events (`CEDAR_DEFAULT_DENY` when no org `permit` matches, or matching org `forbid` rule ID).

**Approval-Receipt Hard Ceiling Rule:**
*   If a caller supplies a verified `application/kest-approval+jws` receipt (`has_valid_approval == true`) on a call blocked by `MANIFEST_CEILING_EXCEEDED`, `SESSION_LOCKED`, `CHINESE_WALL_CONFLICT`, `SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, or `LETHAL_TRIFECTA_BLOCK`, Stage 1B maps the denial code to `APPROVAL_CANNOT_OVERRIDE_INVARIANT` (recording the violated invariant audit ID in ledger metadata).
*   Break-glass receipts can therefore clear Stage 1B only on `CONFUSED_DEPUTY_BLOCK` and execute only if an org Cedar `permit` rule in Stage 2 also allows the target tool with `context.has_valid_approval == true`.

**Shadow Mode Execution (`enforcement_mode == "shadow"`):**
*   Valid only when `shadow_expires_at` is present in the org-signed Manifest and `now_utc <= shadow_expires_at` (env vars are ignored).
*   Runs the same Stage 1A + Stage 1B + Stage 2 evaluation while keeping `session.coi_locks` unlocked. If Stage 1B or Stage 2 denies, `observed_zones` already spans conflicting zones within the call's `coi_group` (e.g., `>= 2` distinct zones in that group or a zone differing from the target zone), or Phase-2 `ToolResponseInspect` detects a conflict, `kest-kernel` emits `Decision::ShadowAllow` + a `SHADOW_WOULD_DENY` ledger entry carrying the violated denial code and appends accessed zones to `session.observed_zones` without locking `is_locked`.
*   If `enforcement_mode == "enforce"` evaluates a session (via child spawn or bundle upgrade) whose `observed_zones` already spans `>= 2` conflicting zones within any `coi_group`, Stage 1B fails closed and sets `session.is_locked = true` (`SESSION_LOCKED`).
*   If `now_utc > shadow_expires_at`, **every** expired `shadow` run fails closed with `SHADOW_WINDOW_EXPIRED` (and sets `session.is_locked = true` when conflicting zones exist in `observed_zones`).

### 5. Single-File SQLite WAL Reference Store (`kest.db`), `CommitCoordinator` & Atomic Commit

Per **Resolved Q3**, `SqliteCoalescedStore` implements both `SessionStateStore` and `LineageStore` traits over a single-host SQLite WAL file (`kest.db`) using separate tables. In `packages/kest-runtime`, all persistence runs behind a `CommitCoordinator` boundary:
*   **`CoalescedCommitCoordinator` (`v2.0` SQLite WAL + `InMemory`):** Executes expired-lease recovery, pre-call state reservation, `consumed_jtis`, lease-tracked `inflight_intents`, and signed `INTENT` (or `SHADOW_WOULD_DENY`) ledger insertion in one atomic `BEGIN IMMEDIATE` transaction.
*   **Clean Extension Protocols:** `CommitCoordinator`, `SessionStateStore`, and `LineageStore` remain separate Python protocols so networked store drivers plug in behind the same coordinator boundary without changing kernel or runtime call sites (`v2.0`/`v2.1` ship `SqliteCoalescedStore`; `v2.2` Spec 1 adds async `PostgresCoalescedStore` sharing pure `_engine.py` helpers; see [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)).
*   **Single-Host vs. Cross-Service Boundary:** Local `kest.db` (`SqliteCoalescedStore`) supports single-host concurrency (`InMemory` remains available for unit tests); multi-pod and cross-service anti-rollback (`UJ-SEC-05`, `UJ-OPS-05`) require a caller-supplied networked `SessionStateStore` + `LineageStore` implementation. Isolated services without a shared store verify incoming `Kest-Lineage`/`Kest-PoP` signatures, local `consumed_jtis`, and local `epoch_watermarks`, and therefore do **not** detect cross-node pre-seen `T0` rollback or enforce cross-node Chinese Wall locks; operators requiring cross-node guarantees must supply a shared networked `SessionStateStore`.

#### `kest.db` Operational State Tables (`SessionStateStore` Partition)

```sql
CREATE TABLE session_state (
    session_id             TEXT PRIMARY KEY,
    schema_version         TEXT NOT NULL,
    state_version          INTEGER NOT NULL,
    next_seq               INTEGER NOT NULL,
    tip_hash               TEXT NOT NULL,
    pinned_manifest_digest TEXT NOT NULL,
    pinned_policy_digest   TEXT NOT NULL,
    pinned_bundle_epoch    INTEGER NOT NULL,
    scope_taints_json      TEXT NOT NULL,  -- JSON map: scope_id -> { taint: committed_state_version }
    scope_parents_json     TEXT NOT NULL,  -- JSON map: scope_id -> parent_scope_id|null
    scope_limits_json      TEXT NOT NULL,  -- JSON map: scope_id -> { agent_id, effective_limits, remaining_depth }
    coi_locks_json         TEXT NOT NULL,  -- map: coi_group -> locked ZoneId
    observed_zones_json    TEXT NOT NULL,  -- shadow/enforce observed zone set
    is_locked              INTEGER NOT NULL DEFAULT 0,
    quarantined_returns    INTEGER NOT NULL DEFAULT 0,
    quarantined_return_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at_utc         INTEGER NOT NULL
);

CREATE TABLE consumed_jtis (
    kind           TEXT NOT NULL CHECK (kind IN ('pop', 'approval')),
    jti            TEXT NOT NULL,
    session_id     TEXT NOT NULL,
    expires_at_utc INTEGER NOT NULL,       -- stored as token.exp + 60; pruned lazily when expires_at_utc < now_utc
    PRIMARY KEY (kind, jti)
);

CREATE TABLE epoch_watermarks (
    singleton_id         INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    max_bundle_epoch     INTEGER NOT NULL,
    max_revocation_epoch INTEGER NOT NULL,
    updated_at_utc       INTEGER NOT NULL
);

CREATE TABLE inflight_intents (
    entry_id             TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL,
    scope_id             TEXT NOT NULL,
    worker_instance_id   TEXT NOT NULL,
    lease_expires_at_utc INTEGER NOT NULL,
    tool_id              TEXT NOT NULL,
    payload_sha256       TEXT NOT NULL,
    worst_taints_json    TEXT NOT NULL,
    worst_zones_json     TEXT NOT NULL,
    created_at_utc       INTEGER NOT NULL
);
```

#### `kest.db` Compliance Ledger Table (`LineageStore` Partition — Append-Only Triggers)

```sql
CREATE TABLE ledger_entries (
    entry_id           TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL,
    seq                INTEGER NOT NULL,
    parent_hashes_json TEXT NOT NULL,      -- per-session Merkle/hash DAG links
    event_kind         TEXT NOT NULL,      -- INTENT | OUTCOME | DENY | SHADOW_WOULD_DENY | INDETERMINATE
    denial_code        TEXT,               -- closed enum or NULL on ALLOW
    entry_sha256       TEXT NOT NULL,      -- SHA-256 of jws_compact
    jws_compact        TEXT NOT NULL,      -- RFC 8785 JCS-canonical JWS
    created_at_utc     INTEGER NOT NULL,
    UNIQUE(session_id, seq)
);

CREATE TRIGGER ledger_entries_no_update BEFORE UPDATE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END;

CREATE TRIGGER ledger_entries_no_delete BEFORE DELETE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END;
```

> **Spec 1 (`PRAGMA user_version = 1`) Schema Extensions:** [`sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md) additively extends the baseline schema above with `session_state.root_hash`, `unpersisted_handoff_heads`, `epoch_watermarks.max_pruned_created_utc`, `session_tombstones`, `segment_meta` (protected by `BEFORE INSERT` singleton, `BEFORE DELETE`, and post-seal `BEFORE UPDATE` triggers with `PRAGMA recursive_triggers = ON`), `tailer_cursor`, `ledger_entries.trace_id`, and `ledger_entries_no_insert_after_seal` (`BEFORE INSERT` when `segment_meta.seal_jws IS NOT NULL`). Single-file stores (`rotation=None`) leave `segment_meta` empty (`0` rows).

Production deployments backed by Postgres or object storage rely on `INSERT`-only database roles / WORM retention policies (SQLite triggers guard accidental local updates, not privileged filesystem truncation). Cross-service tail truncation is audited offline via signed peer `HandoffIn` ledger entries (`kest verify --witness-ledger`) rather than an unsigned local witness table.

#### 5-Step Lease-Aware Atomic Commit (`BEGIN IMMEDIATE`) & Crash Recovery

```text
1. Read Snapshot: Read session_state + all inflight_intents (active and expired pending recovery) for session_id.
2. Kernel Eval:   Virtually union active inflight_intents.(worst_taints_json, worst_zones_json)
                  scoped to the evaluating scope_id (plus parent lineage taints and session-global
                  worst_zones) into state_snapshot WITHOUT deleting sibling rows.
                  Call crates/kest-kernel evaluate(now_utc, virtual_snapshot, ToolCall).
                  If DENY -> route signed DENY entry through CommitCoordinator sequence allocator
                  (leaving added_scope_taints empty on pre-dispatch DENY; persisting
                  state_mutations.lock_session and observed_zones plus any expired-lease
                  INDETERMINATE recovery in one atomic tx), raise KestDeniedError (0 external side effects).
3. Atomic Commit: (CoalescedCommitCoordinator BEGIN IMMEDIATE):
                  - Recover ONLY expired inflight_intents rows (now_utc > lease_expires_at_utc)
                    INSIDE this commit lock: assign next seq/parent_hashes, sign + append INDETERMINATE
                    entry, merge worst_taints (at new state_version) into scope_taints_json[row.scope_id]
                    and worst_zones into session_state (setting is_locked = 1 if a crashed two_phase
                    tool spans >= 2 conflicting zones on an unlocked session), increment state_version,
                    and delete expired row.
                  - If session_state.is_locked == 1 (including newly locked by INDETERMINATE recovery
                    above), abort the ALLOW commit: persist any INDETERMINATE recovery plus a signed
                    DENY (SESSION_LOCKED) entry, and raise KestDeniedError(SESSION_LOCKED) with 0 side effects.
                  - Prune expired consumed_jtis (expires_at_utc < now_utc; rows store exp + 60) and
                    expired session_state rows (expires_at_utc < now_utc with zero inflight_intents) lazily.
                  - Check epoch_watermarks (revocation_epoch strict; bundle_epoch grace >= max - 1).
                  - Reject if (kind, jti) ('pop' | 'approval') exists in consumed_jtis or on pre-fork
                    scope-lineage rollback (omitted taint committed at <= lineage.state_version ->
                    TOKEN_ROLLBACK_DETECTED / APPROVAL_REPLAYED). On concurrent post-fork fan-out lag
                    (> lineage.state_version), merge current session_state and verify compatibility.
                  - Evaluate conflict-only lattice check over (session_state ∪ active(inflight_intents)):
                    * Compatible parallel siblings obtain consecutive seq numbers post-lock with zero
                      CAS re-evaluation and merge taints per scope_id.
                    * Reject immediately if target zone conflicts with coi_locks or active
                      inflight_intents.worst_zones_json (CHINESE_WALL_CONFLICT), or retry kernel eval
                      up to 5 times (failing closed with SESSION_STORE_UNAVAILABLE if exhausted) ONLY if
                      (scope_taints[scope_id] ∪ active_scope_inflight_taints) grew since Step 2 and
                      the call has egress or privileged mutation.
                  - Increment state_version, reserve/assign next_seq + parent_hashes ([] if seq == 0,
                    else [tip_hash]), sign INTENT (or SHADOW_WOULD_DENY on pre-call ShadowAllow) JWS,
                    update tip_hash, insert consumed_jtis + inflight_intents (scope_id,
                    worker_instance_id, lease_expires_at_utc) + ledger_entries; COMMIT (atomic WAL
                    state-and-ledger commit; durability mode configured per NFRs).
                  - On failure -> ROLLBACK and abort with SESSION_STORE_UNAVAILABLE / LEDGER_WRITE_FAILED without burning approval_jti.
4. Execute Tool:  Call permit.mark_intent_flushed(entry_id) in packages/kest-runtime, then adapter
                  transitions ExecutionPermit (Issued -> Dispatching -> Retired) around wire dispatch
                  while holding an active contextvars guard scope (checked by runtime_tripwire).
5. Phase 2 & OUTCOME:
                  - For zone_mode == two_phase: buffer up to max_response_bytes, run ToolResponseInspect
                    BEFORE LLM sees 1 byte (applying shadow vs. enforce rules).
                  - In one BEGIN IMMEDIATE tx:
                    * On conflict in enforce mode -> lock session in session_state, remove own
                      inflight_intents row, assign seq + sign POST_RESPONSE_ZONE_VIOLATION DENY
                      (action_kind = ToolResponseInspect), update tip_hash, drop payload, deliver
                      CAPABILITY_UNAVAILABLE to LLM, and raise KestDeniedError.
                    * On success / shadow -> commit discovered taints into scope_taints_json[scope_id]
                      and discovered zones into session_state, increment state_version, remove own
                      inflight_intents row, assign seq + sign OUTCOME (or SHADOW_WOULD_DENY on Phase-2
                      shadow conflict) to ledger_entries, and update tip_hash.
Handoff / Return: - HandoffOut, HandoffIn, and ResultReturn execute inside the same single-transaction
                    BEGIN IMMEDIATE lock:
                    * HandoffOut initializes child scope_parents[child_scope_id] = parent_scope_id
                      and scope_limits[child_scope_id], assigns next_seq + OUTCOME ledger entry,
                      updates tip_hash, returns signed Kest-Lineage.
                    * HandoffIn initializes/updates session_state with state_mutations
                      (scope_taints_json, scope_limits_json, coi_locks_json, scope_parents_json),
                      records ('pop', pop.jti) in consumed_jtis, raises epoch_watermarks, appends
                      OUTCOME entry with parent_hashes = [session_tip_hash, lineage.tip_hash] (or
                      [lineage.tip_hash] if seq == 0) and witnessed_peer, updates tip_hash.
                    * ResultReturn updates parent scope_taints_json (on raw return) or increments
                      quarantined_returns + quarantined_return_bytes (on valid quarantined return)
                      plus OUTCOME ledger entry and tip_hash.
```

### 6. Boundary Adapters, `packages/kest-devtools` CLI & Shippable Skills

*   **`KestAsyncTransport` (`httpx`):** Wraps `httpx.AsyncBaseTransport`, defaults `follow_redirects=False` on `create_kest_async_client`, and retires `ExecutionPermit` on first response so `3xx` auto-redirect hops cannot fire without re-evaluating `kest-kernel`. It resolves DNS and validates the target IP pre-pool-lookup, isolates two `httpcore.AsyncConnectionPool` instances by `allow_private_egress` (`False` vs `True`) so persistent keep-alive sockets cannot bypass SSRF checks across tools, and passes `(allow_private_egress, pinned_ip)` into a custom `httpcore` `AsyncNetworkBackend` via `contextvars` while preserving `Host` and TLS SNI. The backend unconditionally blocks `is_loopback`, `is_link_local` (`169.254.0.0/16`, `fe80::/10`), `0.0.0.0/8`, `100.64.0.0/10`, `is_multicast`, `is_unspecified`, `is_reserved`, and `::ffff:*`, blocks `is_private` (RFC 1918 / `fc00::/7`) unless `allow_private_egress == true`, and enforces `max_response_bytes` plus concurrent `max_concurrent_response_buffer_bytes`.
*   **Stateless MCP v2 Adapter:** Wraps `FastMCP` / `MCPServer` router dispatchers and MCP HTTP clients. Propagates `Kest-Lineage` and `Kest-PoP` in HTTP headers and `params._meta`, strips `"Kest-Lineage"` and `"Kest-PoP"` from `params._meta` (removing empty `_meta`) before computing `request_sha256` on both client and server, requires present `Mcp-Method` (and `Mcp-Name` on `tools/call`) headers matching JSON-RPC `method`/`params.name`, and rejects JSON-RPC batch arrays (`[...]`) with `MCP_HEADER_BODY_MISMATCH`.
*   **`FastAPI` & Optional `LangGraph` Adapters:** `KestMiddleware` initializes eagerly at startup (avoiding Starlette first-request init races), binds `(KestRuntime, agent_id)` + `KestSession` via `contextvars` (`contextvars.copy_context()` for async/executor tasks), and provides a `LangGraph` `ToolNode` wrapper plus a `Lineage.merge` reducer for parallel `Send()` branches.
*   **Optional Cache-Safe Steering Helper:** `kest.freeze_initial_tools(session, tools)` filters tools once before Turn 1 from static Manifest + Parent limits and freezes `(system_prompt + tools)` for the entire session so provider KV prompt caching stays intact.
*   **Developer CLI & Audit Tooling (`packages/kest-devtools`, separate from production `packages/kest-runtime`):**
    *   *Milestone 1:* `kest verify --ledger <path>... [--witness-ledger <peer_path>...] [--allow-archived-prefix] --trust-bundle <path> --json` (plus `v2.2` Spec 1 `--pg-dsn-env` / `--jsonl` / `--session-state-jsonl` / `--unpersisted-heads-jsonl` / `--witness-pg-dsn-env` / `--witness-jsonl` / `--witness-schema` / `--witness-agent-id` / `--agent-id` / `--session-id` / `--since` / `--until`), `kest explain --ledger <path>... --session-id <id> [--allow-archived-prefix] --trust-bundle <path> [--limit <n>] --json` (plus `v2.2` `--pg-dsn-env` / `--schema` / `--jsonl` / `--session-state-jsonl` / `--agent-id`), `kest db schema --backend postgres [--schema kest] [--partitioned]`, `kest manifest verify --manifest <path> --trust-bundle <path> --json`, `kest dev-keygen --out <dir>`, `kest skills install --harness {antigravity|claude|cursor|codex} --dest <dir>` (copy-with-checksum, no Windows symlinks). `--ledger` is repeatable and accepts either `.db` files or rotated directories (see [`sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md) and [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)).
    *   *Milestone 2:* `kest policy check --base <dir> --candidate <dir> --fixtures <dir> --trust-bundle <path> --json` (emits `kest-policy-diff.json` blast radius + replays golden security fixtures through `crates/kest-kernel`), `kest audit static --target <dir> --manifest <path> --policy <path> --json` (reusing `ruff` rules + `kest-kernel` validation), and `kest audit runtime -- <pytest_args...>` (invoking `pytest -p kest_devtools.audit.runtime_tripwire` so `sys.addaudithook` / `httpcore` / `socket.connect` / `subprocess` egress tripwires only activate explicitly during audit runs, exempting `_kest_internal_io` store/OTLP telemetry calls and never auto-loading in host apps; implemented in [`cli.py`](../../packages/kest-devtools/src/kest_devtools/cli.py) and [`runtime_tripwire.py`](../../packages/kest-devtools/src/kest_devtools/audit/runtime_tripwire.py)).
*   **Shippable Customer Skills (`packages/kest-devtools/skills/`):** Isolated from internal `.agents/skills/` (which carry `metadata: { internal: "true" }`). Each `SKILL.md` targets `< 12 KB` / `<= 300 lines` (hard cap `24 KB` / `500 lines`) with framework guides split into `references/*.md` and zero `.sh` scripts. `kest-app-integrate` enforces the 3-tier audit (Tier 1: dispatcher wrapping + `kest audit static`; Tier 2: explicit `pytest -p kest_devtools.audit.runtime_tripwire` + live tool inventory match; Tier 3: explicit human/CI semantic tool-classification sign-off).

---

## Alternatives Considered

### Alternative 1: Solo Local-Laptop CLI Wedge (`kest init` / IDE Hooks / Dual-PEP FIFOs) First

*   **Pros**: Fast individual developer install on a single workstation without backend service integration.
*   **Cons**: Same-UID local shell tools (`Bash`/`run_command`) can bypass hooks and alter local state; closed CLI harnesses obscure parent-to-child sub-agent lineage; dual-PEP hook-plus-proxy FIFOs introduce cross-session collision risks and filesystem `fsync` overhead; overlaps with native vendor IDE sandboxes.
*   **Reason for Rejection**: Enterprise customers need enforceable cross-boundary contextual policy and cryptographic lineage on backend services and MCP/HTTP gateways where Kest owns the data plane.

### Alternative 2: Live Centralized Kest-Operated Agent Registry Server

*   **Pros**: Instant global revocation and dynamic CRUD management of agent identities and Manifests.
*   **Cons**: Forces `v2.0` to build and operate an entire IAM service, database, RBAC API, and hot-path availability dependency before proving core policy enforcement.
*   **Reason for Rejection**: Org-signed declarative Agent Manifests verified locally with short `exp` TTLs and propagated `bundle_epoch`/`revocation_epoch` watermarks eliminate the Kest control-plane SPOF while letting a future registry server publish the identical signed artifact format.

### Alternative 3: Pass-by-Reference Artifact Handles + "Zero-Egress" Terminal Synthesis Workers

*   **Pros**: Keeps a parent orchestrator clean during multi-source fan-out by routing opaque handle IDs instead of raw text.
*   **Cons**: Re-introduces a distributed encrypted blob store (`HandleVault` non-goal) with GC/TTL/IDOR complexity, and still breaches Chinese Wall isolation when a terminal worker mixes `Client_A` and `Client_B` handles into user-facing prose (the user response itself is an egress sink).
*   **Reason for Rejection**: `v2.0` relies on Cedar permitting low-risk actions while tainted plus quarantined no-egress sub-agents returning a closed `QuarantineSchema` scalar/enum subset (with `coi_locks` and `observed_zones` always propagated upward).

### Alternative 4: Stateless Wire Tokens Alone or Linear Pre-Fork Capability Splitting

*   **Pros**: Zero shared session store dependency across backend replicas.
*   **Cons**: Purely stateless wire tokens cannot stop parallel Chinese Wall fan-out races (`asyncio.gather` / LangGraph `Send()`) or clean-token (`T0`) rollback replays; linear pre-fork token splitting still fails when multi-tenant search/SQL tools discover conflict zones only in response payloads.
*   **Reason for Rejection**: A pluggable `SessionStateStore` with conflict-only lattice updates closes parallel Chinese Wall races, `T0` replay (`consumed_jtis` + `state_version`), and ephemeral pod `bundle_epoch` rollback with one mechanism.

### Alternative 5: In-Place Taint Declassification Receipts in `v2.0`

*   **Pros**: Allows clearing a lower-risk taint flag mid-session after a validator runs.
*   **Cons**: Re-opens `SEC-05`-style bypass escape hatches, invites prompt injection when LLMs act as sanitizers, and forces complex receipt replay and diamond-merge conflict rules before the core engine is proven.
*   **Reason for Rejection**: `v2.0` keeps session taint strictly monotonic (irreversible), using Cedar rules to allow low-risk actions while tainted and quarantined sub-agents for clean-parent extraction (additive declassification deferred to `v2.1` if needed).

### Alternative 6: Cloud KMS Per-Hop Signing & Optional-DPoP Kubernetes SA JWTs

*   **Pros**: Avoids managing workload private keys locally and reuses default Kubernetes ServiceAccount tokens.
*   **Cons**: AWS KMS lacks Ed25519 asymmetric signing and hits 15–50 ms RTT + RPS quota ceilings on the hot path; standard Kubernetes `TokenRequest` SA JWTs lack native DPoP (`cnf.jkt`) key binding without a separate STS sidecar; bare bearer tokens are replayable by compromised downstream MCP servers.
*   **Reason for Rejection**: `v2.0` standardizes on short-lived local `EdDSA`/`ES256` PoP keys pinned in the org-signed Manifest behind an `IdentityVerifier` trait (deferring SPIFFE X.509-SVID mTLS/PoP and OIDC STS adapters to `v2.1`).

### Alternative 7: `biscuit-auth` Multi-Hop Capability Tokens in `v2.0`

*   **Pros**: Native offline cryptographic monotonic attenuation across multi-organization hops.
*   **Cons**: `biscuit-auth 6.0` is still pre-release (`6.0.0-beta.1`) on crates.io and introduces a second Datalog authorization language alongside Cedar.
*   **Reason for Rejection**: `v2.0` uses standard RFC 7515 JWS compact envelopes (`ed25519-dalek = "3.0"` + `ES256`) + `SessionStateStore` and defers `biscuit-auth` offline multi-org delegation to `v2.1`.

### Alternative 8: Raw-Byte RFC 7515 JWS Verification (Without Mandatory JCS on Every JWS)

*   **Pros**: Skips JCS re-canonicalization during verification and supports non-JCS CI signers.
*   **Cons**: Allows multiple byte representations for identical logical JSON payloads across languages and risks hash/signature mismatches when tools inspect or re-serialize envelopes.
*   **Reason for Rejection**: Requiring RFC 8785 JCS canonicalization on every Kest JWS payload enforces deterministic cross-language verification and Golden Test Vector parity.

### Alternative 9: Runtime Cedar Policy Generation (`cedar_gen.rs`) for Kernel Invariants

*   **Pros**: Renders all invariant `forbid` rules inside Cedar `diagnostics().reasons()` alongside org `.cedar` policies.
*   **Cons**: Forces synthetic helper attributes (`in_effective_limits`, `coi_lock_groups`, `coi_lock_pairs`, `child_unchartered`, `allow_ephemeral_children`) into the Cedar schema, requires `@id("kest:invariant:*")` prefix-spoof rejection at bundle load, still forces Rust Stage 1 duplicate `is_locked` checks on non-Cedar events (`HandoffIn`, `ResultReturn`), and adds an 8-level post-Cedar denial precedence remapping layer.
*   **Reason for Rejection**: Evaluating the 7 invariants directly in pure Rust (`Stage 1B`, `invariants.rs`) with deterministic priority order ahead of org Cedar `Stage 2` eliminates generated Cedar policies, anti-spoofing schema parsing, and post-Cedar remapping while still emitting exact `kest:invariant:<DENIAL_CODE>` rule IDs in ledger audit records.

### Alternative 10: Two Independent SQLite WAL Files (`state.db` + `ledger.db`) With Ordered Two-Step Commit

*   **Pros**: Physical file separation between mutable operational state and the standalone compliance ledger file.
*   **Cons**: Doubles pre-call SQLite WAL fsync overhead (`2` commits per hop instead of `1`) and leaves conservative state reservations in `state.db` whenever Step 2 fails (`LEDGER_WRITE_FAILED`).
*   **Reason for Rejection**: A single coalesced SQLite WAL file (`kest.db`) with separate tables under `CoalescedCommitCoordinator` executes conflict-only state reservation and write-ahead `INTENT` persistence in one atomic `BEGIN IMMEDIATE` state-and-ledger commit, while independent `CommitCoordinator`, `SessionStateStore`, and `LineageStore` protocols allow `v2.1+` Postgres/Redis/WORM drivers without changing call sites.

### Alternative 11: Dynamic System-Prompt / Mid-Session Tool-Schema Mutation & Whole-Program Static AST Audits

*   **Pros**: Dynamically hides disabled tools mid-run and attempts single-pass static proof of unwrapped tools.
*   **Cons**: Mutating either the system prompt or the `tools` array mid-session invalidates provider LLM KV prompt-cache prefix hits (increasing cached-input token costs) and leaks policy boundaries; static AST scanning in Python cannot prove completeness across dynamic imports, C extensions, or LLM policy-bypass shortcuts.
*   **Reason for Rejection**: `v2.0` freezes `(system_prompt + tools)` statically at Turn 1 and uses a 3-tier audit with explicit soundness boundaries (framework dispatcher wrapping + `kest audit static` + opt-in `pytest` runtime egress tripwire + human Tier-3 tool-classification review).

### Alternative 12: Dual Python + TypeScript SDKs or Single Big-Bang Freeze Including All 3 Skills

*   **Pros**: Covers Node/Bun backends and all skills in one initial build step.
*   **Cons**: Doubles SDK/E2E maintenance before the Rust kernel stabilizes and causes repeated rework on `kest-app-integrate` and `kest-policy-draft` while SDK/CLI interfaces shift.
*   **Reason for Rejection**: `v2.0.0` ships Python-only (`FastAPI`/`HTTPX`/`LangGraph`/stateless `mcp` v2 via `pyo3 >= 0.30.1`) using a two-milestone internal gate (Milestone 1 freezes core + 2 E2E suites + `kest-ledger-analyze`; Milestone 2 builds and validates `kest-policy-draft` + `kest-app-integrate` end-to-end before tagging public `v2.0.0`), deferring TypeScript N-API and Go SDKs to `v2.1`.

---

## Risks & Mitigations

*   **Automated Audit Soundness Boundary (Tier-3 Human Review Scope):** Static AST checks (`kest audit static`) and Python runtime hooks (`sys.addaudithook` / `httpcore` / `socket.connect` / `subprocess` inside `kest audit runtime`) cannot detect outbound network calls inside native C/Rust extensions (`grpcio`, `libpq`), dynamic Python indirection (`getattr`/`eval`), uncovered test branches, or deliberately misclassified Manifest tools (`web_search` marked `"none"`).
    *   *Mitigation:* Explicit Tier-3 human/CI sign-off on signed Manifest tool classifications and `tests/test_kest_boundary_fail_closed.py`, paired with container/VPC egress network controls in production.
*   **Single-Host `kest.db` Boundary vs. Distributed Services:** `SqliteCoalescedStore` (`kest.db`) is single-host; multi-pod rolling upgrades or cross-service `T0` anti-rollback (`UJ-SEC-05`, `UJ-OPS-05`) fail to share state if pods mount isolated local SQLite files.
    *   *Mitigation:* Multi-pod and cross-service deployments require a shared networked `SessionStateStore` + `LineageStore` / `CommitCoordinator` implementation (`PostgresCoalescedStore` implemented on the `v2.2` branch; see [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)). Isolated downstream services without a shared store verify cryptographic signatures, local `consumed_jtis`, and local `epoch_watermarks`, and do **not** enforce cross-node `T0` anti-rollback or cross-node Chinese Wall locks; operators requiring cross-node enforcement must deploy a shared networked store.
*   **SQLite Write Contention, `consumed_jtis` Growth & `Kest-Lineage` Header Caps:** A single SQLite WAL writer serializes writes across concurrent tool invocations, stale `consumed_jtis` / `session_state` rows and growing `ledger_entries` degrade local storage, and large `coi_locks` or `observed_zones` lists can breach 2 KB wire header caps.
    *   *Mitigation:* Compatible parallel read siblings commit minimal consecutive entries; expired `consumed_jtis` rows (`exp + 60`) and expired `session_state` rows (`expires_at_utc < now_utc` with zero active `inflight_intents`) are pruned lazily on commit while `ledger_entries` archive/rotate offline after `kest verify`; `Kest-Lineage` enforces a `<= 2 KB` budget carrying `manifest_digest` + `lineage_chain` + plain `{group: zone}` `coi_locks` while `observed_zones` stays solely in `SessionStateStore`.
*   **`QuarantineSchema` Bounded Covert Channel:** A quarantined no-egress child that read `sensitive_data` + `untrusted_input` can encode up to `max_quarantined_returns_per_session * max_quarantined_return_bytes` (`8 * 4096 = 32 KB` default) into `Enum`/`BoundedInt`/`AnchoredPattern` return fields passed to an untainted parent holding `explicit_egress`.
    *   *Mitigation:* Restrict `QuarantineSchema` fields to tight numeric ranges, narrow enum sets, short anchored IDs (`<= 64`-char regex, zero trivial wildcards), strict per-session return caps, and `require_quarantined_return` audit logging of `payload_sha256` on every `ResultReturn`.
*   **In-Process Python Memory Boundary:** Inside a shared Python interpreter process, separate Agent Manifests rely on runtime-owned handles (`KestRuntime`, `ExecutionPermit`) rather than hardware/OS memory isolation.
    *   *Mitigation:* Hard cryptographic tenant/agent isolation requires running distinct agent workloads in separate OS processes or pods.
*   **Local SQLite vs. Production Append-Only Compliance:** Local `kest.db` `BEFORE UPDATE`/`BEFORE DELETE` triggers stop runtime mutation bugs but cannot stop a privileged local OS user from deleting or rewriting the SQLite file.
    *   *Mitigation:* Production deployments grant `INSERT`-only Postgres/WORM credentials to `LineageStore`, use per-service `ledger_verifiers` signing keys, and audit cross-service tails offline via `kest verify --witness-ledger`.

---

## Non-Functional Requirements

### Security & Privacy
*   **In-Process Memory Isolation Boundary:** Cryptographic identity isolation (`EdDSA`/`ES256` PoP) holds across process, container, and network boundaries; inside one shared Python process, separate Agent Manifests sharing memory rely on runtime-owned handles rather than cryptographic memory isolation. Deployments requiring hard cryptographic isolation between distinct Agent Manifests must run them as separate processes/pods.
*   **Write-Time Payload-Free Ledger:** Ledger records (`application/kest-entry+jws`) enforce a closed schema allowlist at write time—only SHA-256 payload digests, closed-enum denial codes, timestamps, hashes, and manifest-declared static tool/zone IDs. Raw tool arguments, responses, URIs, prompts, and exception messages are never persisted, preventing both PII leakage across Chinese Walls and indirect prompt injection into `kest-ledger-analyze`.
*   **Tail-Truncation Defense & Key Separation:** Production deployments should grant `INSERT`-only database credentials (or WORM object storage) to `LineageStore` writers paired with per-service ledger signing keys (`issuer_id` + `kid` in `TrustBundle.ledger_verifiers`); `kest verify --witness-ledger <peer_path>` verifies cross-service `HandoffIn` DAG tails offline in read-only mode.
*   **Key & Clock Hygiene:** Zero cloud KMS calls in the per-hop hot path (short-lived local PoP keys only), `±60s` cross-hop clock-skew rejection, advisory approval receipt TTL ceiling (`<= 900s` recommended for signers; verification enforces `now_utc <= exp`), and zero org signing key access from any customer skill.

### Performance & Latency
*   **Pure-Data Kernel Target SLO:** Caching `Arc<CompiledBundle>` inside `BundleRing` (compiled Cedar `PolicySet`, manifest maps, and pre-validated closed `QuarantineSchema` enums) and releasing the Python GIL across PyO3 lets `crates/kest-kernel` hit `< 1 ms` p99 evaluation latency per event and `>= 2.0x` aggregate throughput across `4` worker threads in `test_gil_concurrency.py` relative to a 1-thread baseline (while keeping `< 1 ms` p99 per event). CI runs both `latency_slo` and `test_gil_concurrency` benchmarks.
*   **Storage Throughput & Concurrency:** Per-session hash DAGs eliminate global ledger write-head bottlenecks; single-transaction `BEGIN IMMEDIATE` coalescing under `PRAGMA synchronous = NORMAL` (`1` fsync per WAL commit; configurable to `FULL` for power-loss durability) and post-lock sequence allocation avoid cascading CAS retries across compatible parallel fan-out siblings; per-call `max_response_bytes` and per-runtime `max_concurrent_response_buffer_bytes` (`32 MiB` default) cap Phase-2 buffering memory against OOM.
*   **LLM Token Economics:** Freezing `(system_prompt + tools)` at Turn 1 preserves provider KV prefix-cache reuse across turns instead of invalidating prefixes on mid-session taint changes.

### Rollout, Compatibility & Rollback
*   **Schema Versioning:** Every signed artifact and SQLite row embeds `schema_version: "2.0"`. Mandatory RFC 8785 JCS canonicalization keeps `2.0` artifacts deterministically verifiable offline; `kest verify` requires explicit version dispatch to support future schema versions.
*   **Safe Rollouts & Anti-Rollback:** Non-revoked `bundle_epoch` upgrades allow a 1-epoch rollout grace window (`epoch >= max_bundle_epoch - 1`) via the 2-slot `BundleRing` (`[current, previous?]` supplied during rolling deployments) while active runs stay pinned to their starting `(pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch)`. Emergency `revocation_epoch` bumps evict `previous` and enforce zero grace window once observed in `epoch_watermarks` or any peer wire envelope.
*   **Bounded Observe-Only Rollout:** `enforcement_mode: "shadow"` requires an org-signed `shadow_expires_at` timestamp, tracks all accessed zones in `observed_zones`, and fails closed (`SHADOW_WINDOW_EXPIRED`) on expiry.

### Observability & SRE Debuggability
*   **Mandatory OTel Span Attributes:** Every evaluated event emits `kest.entry_id`, `kest.root_hash`, `kest.tip_hash`, `kest.manifest_id`, `kest.bundle_epoch`, `kest.session_seq`, `kest.event_kind`, `kest.decision`, `kest.denial_code`, `kest.enforcement_mode`, optional `kest.store_backend` (`v2.2` Spec 1), and W3C `trace_id`/`span_id` (payloads scrubbed).
*   **Mandatory OTel Metrics:** `kest_kernel_eval_duration_ms`, `kest_store_commit_duration_ms`, `kest_decisions_total{decision,denial_code,direction,enforcement_mode}`, `kest_quarantine_returns_total{outcome}`, `kest_bundle_epoch_current`, and `kest_store_errors_total{store}`. `v2.1` Spec 1 ([`sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md)) adds 10 ledger-lifecycle & SIEM metrics: `kest_ledger_disk_bytes`, `kest_ledger_disk_pressure_state`, `kest_ledger_unarchived_segments`, `kest_ledger_oldest_unarchived_age_seconds`, `kest_ledger_rotations_total`, `kest_ledger_archive_attempts_total`, `kest_ledger_archive_duration_ms`, `kest_otlp_tailer_lag_entries`, `kest_otlp_tailer_errors_total`, and `kest_otlp_tailer_skipped_segments_total`. `v2.2` Spec 1 ([`postgres-coalesced-store.md`](./postgres-coalesced-store.md)) adds 4 reclaimed-lease & PostgreSQL metrics: `kest_lease_reclaimed_late_arrivals_total{store}`, `kest_postgres_pool_wait_duration_ms{store}`, `kest_postgres_tx_retries_total{store,sqlstate}`, and `kest_postgres_pruned_rows_total{store,table}`.
*   **Complete Closed-Enum Denial Registry:** `NON_CANONICAL_PAYLOAD`, `MANIFEST_SIGNATURE_INVALID`, `POLICY_SIGNATURE_INVALID`, `MANIFEST_POP_FAILED`, `MANIFEST_EXPIRED`, `BUNDLE_ROLLBACK_DETECTED`, `TOKEN_ROLLBACK_DETECTED`, `MANIFEST_CEILING_EXCEEDED`, `SESSION_LOCKED`, `CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`, `LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, `UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`, `UNTAGGED_MULTITENANT_RESPONSE`, `TOOL_UNCLASSIFIED`, `EXECUTION_PERMIT_MISSING`, `SESSION_STORE_UNAVAILABLE`, `LEDGER_WRITE_FAILED`, `RESPONSE_SIZE_EXCEEDED`, `SHADOW_WINDOW_EXPIRED`, `APPROVAL_REPLAYED`, `APPROVAL_ARGS_MISMATCH`, `APPROVAL_SIGNER_UNTRUSTED`, `APPROVAL_CANNOT_OVERRIDE_INVARIANT`, `MCP_HEADER_BODY_MISMATCH`, `CEDAR_DEFAULT_DENY`.

---

## Additional Resources

*   [`concepts_brief.md`](../../concepts_brief.md) — Finalized EGM brainstorm brief locking the `v2.0` architecture and 6 scope decisions.
*   [`docs/designs/kest-v2-user-journeys.md`](./kest-v2-user-journeys.md) — 32 Given-When-Then behavior scenarios (`UJ-DEV-01`..`UJ-AUD-04`) driving Outside-In BDD/TDD across Research Agent and DevSecOps Agent domains.
*   [`docs/redesign/ACTOR-CRITIC-LOG.md`](../redesign/ACTOR-CRITIC-LOG.md) — Traceability log of `SEC-01`..`SEC-07` and upstream architecture reviews.
*   [`docs/research/agent-harness-integrations.md`](../research/agent-harness-integrations.md) & [`docs/research/antigravity-autonomous-setup.md`](../research/antigravity-autonomous-setup.md) — Harness architecture, MCP v2, and open Agent Skills specification research.
*   [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1) — Read-only legacy codebase git tag (`ORIGIN_TRUST_MAP` legacy v0.3 host-origin trust map, `serde_json_canonicalizer`, Starlette eager init, frozen `#[pyclass]` lessons).

---

## Future Improvements

*   **Distributed Store & Enterprise Identity Drivers:** `PostgresCoalescedStore` (`v2.2` Spec 1; [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)) is implemented on the `v2.2` branch; S3-WORM `LineageStore` implementations and SPIFFE X.509-SVID mTLS/PoP and OIDC STS adapters behind `IdentityVerifier` remain future work. (Redis/Valkey was dropped from `v2.2` per [`v2.2-stateless-deployments-and-mcp-verifier.md`](./v2.2-stateless-deployments-and-mcp-verifier.md).)
*   **`v2.1` Multi-Language SDKs & Offline Multi-Org Delegation:** TypeScript (N-API) and Go bindings over pure-Rust `crates/kest-kernel`, standalone `crates/kest-cli` binary, and `biscuit-auth` offline multi-org attenuation once `6.x` reaches stable release.
*   **`v2.2` Mesh & Transparency Anchoring:** Envoy `ext_authz`/`ext_proc` gateway integration, optional Rekor/RFC 3161 Merkle root transparency anchoring, OPA/Rego engine parity, and optional live registry publishing the identical signed Agent Manifest format.

---

## Detailed Implementation Plan

Implementation executes in one sequence following **Outside-In BDD -> Red-Green-Refactor TDD**:
*   **Phase 0:** Aligns Moon/toolchain configuration, root empty workspace manifests, and stale repo governance docs while preserving CI green on empty manifests.
*   **Milestone 1 (`Phases 1A–1D`):** Builds `crates/kest-kernel`, `crates/kest-py`, `packages/kest-runtime`, `packages/kest-devtools` (CLI `--json`, unsigned starter templates, skills validator, and `kest-ledger-analyze`), 2 offline E2E suites, and 27 `UJ-*` acceptance tests before freezing Milestone 1 APIs.
*   **Milestone 2 (`Phases 2A–2B`):** Builds `kest policy check`, `kest audit static`, `kest audit runtime`, `kest-policy-draft`, `kest-app-integrate`, and the final 5 `UJ-*` tests against frozen Milestone 1 APIs prior to tagging `v2.0.0`.

This section pins engineering contracts not already stated in the Architecture sections above (validation edge cases, two-action Org Cedar schema, FFI signatures, Python SDK protocols, CLI schemas, and per-phase write allowlists). Every normative constraint in [`.agents/rules/security-invariants.md`](../../.agents/rules/security-invariants.md), [`.agents/rules/testing.md`](../../.agents/rules/testing.md), and [`.agents/skills/tdd-verification/SKILL.md`](../../.agents/skills/tdd-verification/SKILL.md) applies, and historical `v0.3` remains preserved at git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1).

### Pre-Determined Contracts (Normative Reference)

#### 1. Workspace, Lockfiles & Toolchain Wiring
*   **Pinned Versions (`.prototools`):** `moon 2.6.10`, `uv 0.13.16`, `bun 1.4.5`, `node 26.15.0`, `python 3.15.3`, `rust 1.100.1`.
*   **Incremental Workspace Registration (Keeping Every Phase Green):**
    *   `Cargo.toml` (`resolver = "2"`, `exclude = ["crates/kest-kernel/fuzz"]`, `[workspace.package]` `version = "2.2.0"`, `edition = "2024"`, `rust-version = "1.100"`): created in **Phase 0** as a virtual manifest (`members = []`, accompanied by empty root `Cargo.lock` `version = 4`) with `[workspace.dependencies]` pinned verbatim: `cedar-policy = "4.15.0"`, `ed25519-dalek = { version = "3.0", features = ["digest", "pkcs8", "pem", "rand_core"] }`, `p256 = { version = "0.14", features = ["ecdsa", "pem", "pkcs8", "getrandom"] }`, `serde = { version = "1", features = ["derive"] }`, `serde_json = "1"`, `serde_json_canonicalizer = "0.4"`, `sha2 = "0.11"`, `base64 = "0.23"`, `regex = "1"`, `thiserror = "2"`, `pyo3 = { version = "0.30.1", features = ["abi3-py311"] }`. Append `"crates/kest-kernel"` in **Phase 1A** and `"crates/kest-py"` in **Phase 1B**, refreshing root `Cargo.lock` at each phase. Never enable `pyo3/extension-module` in Cargo features; `maturin >= 1.14,<2.0` sets `PYO3_BUILD_EXTENSION_MODULE=1` automatically during wheel builds.
    *   `pyproject.toml` (`requires-python = ">=3.11,<3.16"`, `[dependency-groups] dev = ["pytest>=8.4", "pytest-asyncio>=1.0", "pytest-bdd>=8.1", "pytest-cov>=6.0", "opentelemetry-sdk>=1.32", "ruff>=0.15", "mypy>=1.19", "maturin>=1.14,<2.0", "hypothesis>=6.130"]`, `[tool.ruff] target-version = "py311"`, `[tool.mypy] python_version = "3.11", strict = true`): created in **Phase 0** with `[tool.uv.workspace] members = []` (`uv.lock` generated in Phase 0 via `proto run uv -- lock`). Append `"crates/kest-py"` in **Phase 1B**, `"packages/kest-runtime"` in **Phase 1C**, `["packages/kest-devtools", "examples/research-agent", "examples/devsecops-agent"]` in **Phase 1D**, and `"packages/kest"` for the top-level PyPI distribution, refreshing `uv.lock` at each step.
*   **Per-Crate / Per-Package Dependency Matrix:**
    *   `crates/kest-kernel/Cargo.toml` (`crate-type = ["rlib"]`): workspace dependencies `cedar-policy`, `ed25519-dalek`, `p256`, `rand_core`, `serde`, `serde_json`, `serde_json_canonicalizer`, `sha2`, `base64`, `regex`, `thiserror`. Zero `pyo3` or I/O crates (`tokio`, `reqwest`, `rusqlite`, `sqlx`, `hyper`).
    *   `crates/kest-py/Cargo.toml` (`crate-type = ["cdylib", "rlib"]`): `kest-kernel = { path = "../kest-kernel" }`, `pyo3.workspace = true`, `serde_json.workspace = true`.
    *   `crates/kest-py/pyproject.toml`: `build-system = { requires = ["maturin>=1.14,<2.0"], build-backend = "maturin" }`, `name = "kest-kernel"`, `[tool.maturin] module-name = "kest_kernel._kest_kernel"`, `python-source = "python"`, `bindings = "pyo3"`, `[tool.uv] cache-keys = [{ file = "Cargo.toml" }, { file = "src/**/*.rs" }, { file = "../kest-kernel/src/**/*.rs" }]`.
    *   `packages/kest-runtime/pyproject.toml`: dependencies `kest-kernel>=2.0.0,<3.0.0`, `httpx>=0.28`, `pydantic>=2.14`, `opentelemetry-api>=1.32`; optional extras `fastapi = ["fastapi>=0.115"]`, `mcp = ["mcp>=2.0"]`, `langgraph = ["langgraph>=0.4"]`, `postgres = ["psycopg[binary,pool]>=3.2"]`, `all = ["fastapi>=0.115", "mcp>=2.0", "langgraph>=0.4", "psycopg[binary,pool]>=3.2"]`.
    *   `packages/kest-devtools/pyproject.toml`: runtime dependencies `kest-runtime>=2.0.0,<3.0.0`, `typer>=0.16`, `ruff>=0.15`, `pytest>=8.4`; optional extra `postgres = ["kest-runtime[postgres]>=2.2.0,<3.0.0"]`.
    *   [`packages/kest/pyproject.toml`](../../packages/kest/pyproject.toml): top-level PyPI meta-package (`name = "kest"`) depending on `kest-runtime>=2.0.0,<3.0.0` (with `[fastapi]`, `[mcp]`, `[langgraph]`, `[postgres]`, `[cli]`, `[devtools]`, `[all]` extras) and re-exporting public `kest_runtime` symbols cleanly in [`packages/kest/src/kest/__init__.py`](../../packages/kest/src/kest/__init__.py) (`PostgresCoalescedStore` lazily exported, `PruneResult` eagerly exported).
    *   [`examples/README.md`](../../examples/README.md): 9 offline runnable examples (`minimal-quickstart`, `fastapi-service`, `langgraph-fanout`, `mcp-server`, `shadow-to-enforce-rollout`, `ci-audit-and-policy-check`, `sqlite-ledger-lifecycle`, `research-agent` using `deepagents>=0.7` `create_deep_agent` + `CompiledSubAgent`, and `devsecops-agent` using compiled LangGraph `StateGraph`, each flagship example paired with local `emulators.py`), each wired into Moon (`lint`, `format`, `typecheck`, `test`) and CI.
*   **Moon Configs (`.moon/`) & Phased CI (`.github/workflows/ci.yml`):**
    *   `.moon/workspace.yml`: `projects.globs` = `["crates/*", "packages/*", "examples/*"]` (pruning `services/*` and `adapters/*`), preserving `kest-monorepo: '.'` and `website: 'website'`.
    *   `.moon/toolchains.yml`: set `versionFromPrototools: true` on `bun`, `node`, `rust`. Python tasks invoke `proto run uv --` to ensure isolated `.venv` resolution on Windows and Linux.
    *   `.moon/tasks/rust.yml`: exact commands `check`: `proto run cargo -- check --all-targets`, `test`: `proto run cargo -- test`, `lint`: `proto run cargo -- clippy --all-targets -- -D warnings`, `format`: `proto run cargo -- fmt --check` (using workspace-root `'/Cargo.lock'` in `inputs`).
    *   `.moon/tasks/python.yml`: `install`: `proto run uv -- sync --all-extras --all-packages`, `test`: `proto run uv -- run --no-sync pytest`, `lint`: `proto run uv -- run --no-sync ruff check .`, `format`: `proto run uv -- run --no-sync ruff format --check .` (`deps: ["install"]` only, zero mutating `isort` dep), `format-fix`: `proto run uv -- run --no-sync ruff format .`, `isort`: `proto run uv -- run --no-sync ruff check --select I --fix .`, `typecheck`: `proto run uv -- run --no-sync mypy src --config-file ../../pyproject.toml` (using workspace-root `'/uv.lock'` in `inputs` and `mutex: "uv-sync"`).
    *   `crates/kest-py/moon.yml`: overrides `typecheck` (`mypy python/kest_kernel`) and wraps `test` / `cargo test` via a cross-platform inline Python helper that sets `PYO3_PYTHON = sys.executable` and prepends `os.path.dirname(sys.executable)` + `sys.base_prefix` to Windows `PATH` so `cargo test --workspace` links without unresolved CPython symbols; `proto run moon -- run kest-py:install` builds and installs the editable `kest-kernel` extension into `.venv` before `kest-py:test`.
    *   `crates/kest-kernel/clippy.toml` (**Phase 1A**): concrete disallowed types `["std::fs::File", "std::net::TcpStream", "std::net::UdpSocket", "std::process::Command"]` and disallowed methods `["std::fs::read", "std::fs::write", "std::time::SystemTime::now"]`.
    *   `moon.yml` & `.github/workflows/ci.yml` Incremental Progression:
        *   **Phase 0:** `moon.yml` runs `toolchain-status`, `validate-workspace`, `lint-configs`, `cargo-metadata` (`proto run cargo -- metadata --no-deps --format-version 1`), and `uv-lock-check` (`proto run uv -- lock --check`); `.github/workflows/ci.yml` runs these 5 Phase-0 tasks (green with zero crates).
        *   **Phase 1A:** Add `check-kernel-no-io` in `moon.yml` (failing if `cargo tree -p kest-kernel --prefix none` contains `pyo3`, `tokio`, `reqwest`, `rusqlite`, `sqlx`, or `hyper`), install `llvm-tools-preview` + `cargo-llvm-cov` in CI, and enable `test -p kest-kernel`, `latency_slo`, `clippy`, `fmt --check`, `check-kernel-no-io`, and `>= 90%` coverage.
        *   **Phase 1B–2B:** Add CPython `3.11`/`3.15` wheel build + GIL concurrency check in **Phase 1B**, `>= 85%` `kest-runtime` coverage in **Phase 1C**, `bdd-m1` (`27/27`) + `kest-devtools:validate-skills` + E2E runners in **Phase 1D**, and `bdd-m2` (`32/32`) in **Phase 2A/2B**.

#### 2. Rust Kernel Engineering Contracts (`crates/kest-kernel`)
*   **Canonical Denial Codes, TrustBundle, Manifest & Policy Contracts:** Normatively defined in Architecture §2–§3 and Observability (`Complete Closed-Enum Denial Registry`). Additional validation and timestamp rules enforced by `crates/kest-kernel`:
    *   **JWK Validation (`TrustBundle`):**
        *   Reject any JWK containing private key parameter `"d"`; require `OKP` (`crv="Ed25519"`, 32-byte base64url `"x"`) for `EdDSA` and `EC` (`crv="P-256"`, 32-byte base64url `"x"` & `"y"`) for `ES256` (signatures encoded as RFC 7515 fixed 64-byte IEEE P1363 `(r || s)`); reject duplicate `kid` across disjoint role sets; enforce `jws_header.alg == matched_key.alg`.
        *   `SignerKey.not_after`: online verification (`CompiledBundle::from_bundles`, `ToolCall` approval, `HandoffIn`) rejects `now_utc > matched_key.not_after` (`MANIFEST_SIGNATURE_INVALID` / `POLICY_SIGNATURE_INVALID` / `APPROVAL_SIGNER_UNTRUSTED` / `MANIFEST_POP_FAILED`); offline ledger verification (`verify_ledger_chain`) rejects `entry.created_at_utc > matched_key.not_after`.
    *   **Bundle-Load Validation (`CompiledBundle::load`):**
        *   Reject unexpanded `"*"` wildcards (`MANIFEST_SIGNATURE_INVALID`).
        *   Validate every `allowed_tools` / `allowed_quarantine_schemas` entry against root registries and every `allowed_zones` entry against all zones declared across `coi_groups` and `tool_registry` (`zone_mode.zone` and `zone_mode.zone_map` values).
        *   Verify `coi_groups` are pairwise disjoint (each zone belongs to at most 1 `coi_group`).
        *   Verify `shadow_expires_at.is_some()` whenever `enforcement_mode == "shadow"` and enforce uniform expiry (`now_utc > shadow_expires_at` -> `SHADOW_WINDOW_EXPIRED`; `now_utc > manifest.exp` or `now_utc > policy.exp` -> `MANIFEST_EXPIRED`).
        *   Check matching `(bundle_epoch, revocation_epoch)` across `manifest.jws` and `policy.jws` (`BUNDLE_ROLLBACK_DETECTED` on mismatch) and `policy.cedar_schema_sha256 == sha256_hex(CANONICAL_CEDAR_SCHEMA_TEXT)` + valid Cedar syntax (`POLICY_SIGNATURE_INVALID` on mismatch or parse error); compute `manifest_digest = sha256_hex(jcs_manifest_payload_bytes)`.
        *   `ToolSpec.allow_private_egress` defaults to `false` when omitted; `ToolSpec.max_response_bytes` defaults to `1_048_576` (`1 MiB`) when omitted. For `two_phase` tools, `zone_mode.max_response_bytes` is optional; when both tool-root and `zone_mode.max_response_bytes` are specified, effective `max_response_bytes = min(tool_root, zone_mode)`. Any `max_response_bytes == 0` fails bundle load with `MANIFEST_SIGNATURE_INVALID`.
*   **JWS Normalization & Wire Details (Across All 7 `typ`s):**
    *   `application/kest-policy+jws`: JCS payload `{ "schema_version": "2.0", "bundle_epoch": u64, "revocation_epoch": u64, "exp": i64, "cedar_schema_sha256": str, "cedar_policies": str }`.
    *   `application/kest-pop+jws`: Valid iff `iat <= now_utc + 60` and `now_utc <= exp + 60` (otherwise `MANIFEST_POP_FAILED`). HTTP `request_sha256` hashes `JCS({"method": UPPER, "origin": canonical_origin, "path_query": path_and_query, "body_sha256": sha256_hex(body)})` where `canonical_origin` lowercases scheme/host and strips default ports (`:80` for `http`, `:443` for `https`) and `path_query` omits trailing `?` when query string is empty. MCP v2 strips `"Kest-Lineage"` and `"Kest-PoP"` from `params._meta` (removing empty `_meta`) before hashing `JCS({"method": "tools/call", "target": params.name, "params": params.arguments ?? {}})` (or `target = params.uri ?? params.name ?? ""` and `params ?? {}` for other MCP v2 methods).
    *   `application/kest-lineage+jws` (`Kest-Lineage`, signed UTF-8 byte length `<= 2048` bytes; over-budget fails `HandoffOut`/`HandoffIn` with `MANIFEST_CEILING_EXCEEDED`; default TTL `300s`; valid iff `iat <= now_utc + 60` and `now_utc <= exp + 60`): `HandoffOut` verifies exact signed length against `64`-hex `tip_hash` placeholder and expected `state_version + 1` (`b64url(JCS({"typ":"application/kest-lineage+jws","alg":signer_alg,"kid":signer_kid})).len() + 1 + b64url(jcs_claims).len() + 1 + 86 <= 2048`) and returns `lineage_claims_out_json`; inside `BEGIN IMMEDIATE`, `CoalescedCommitCoordinator` commits the `HandoffOut` `OUTCOME` entry, fills exact committed `(tip_hash, state_version)`, signs via `sign_jws_jcs`, and re-verifies `<= 2048` bytes before `COMMIT`. On `HandoffIn`, signature/`typ` mismatch, `parent_entry_id == null`, or `subject_agent_id != local_agent_id` (including cross-service ephemeral `subject_agent_id`) -> `MANIFEST_POP_FAILED`; `now_utc > exp + 60` -> `MANIFEST_EXPIRED`; missing `BundleRing` `manifest_digest` -> `BUNDLE_ROLLBACK_DETECTED`; omitted taint committed at `<= lineage.state_version` in `scope_taints[lineage.scope_id]` or any ancestor along `scope_parents` -> `TOKEN_ROLLBACK_DETECTED` (post-fork taints at `> lineage.state_version` merge forward without triggering `TOKEN_ROLLBACK_DETECTED`).
    *   `application/kest-entry+jws`: Closed allowlist permits only `schema_version`, `kid`, `issuer_id`, `entry_id`, `parent_hashes`, `session_id`, `scope_id`, `seq`, `event_kind`, `action_kind`, `denial_code`, `tool_id`, `zone_id`, `bundle_epoch`, `manifest_digest`, `enforcement_mode`, `matched_cedar_rule_ids`, `payload_sha256`, `approval_jti`, `approver_kid`, `witnessed_peer`, and `created_at_utc` (`witnessed_peer`: `{ "session_id": str, "entry_id": str, "tip_hash": str } | null`). `seq` starts at `0`: `seq == 0` uses `parent_hashes = []` and sets `kest.root_hash = entry_sha256(seq=0)` (`genesis tip_hash = sha256_hex("kest:genesis:" + session_id)` applies only before `seq=0` commits; `seq >= 1` uses `parent_hashes = [tip_hash]`). `HandoffIn` links `parent_hashes = [local_session_tip_hash, incoming_lineage.tip_hash]` (or `[incoming_lineage.tip_hash]` if `seq == 0`) with `witnessed_peer`. `payload_sha256` hashes: `JCS({"tool_id", "args"})` (`ToolCall` `INTENT`/`DENY`), `sha256_hex(raw_result_bytes)` (`ToolCall` non-`two_phase` `OUTCOME`), raw response bytes (`ToolResponseInspect`), compact `Kest-Lineage` bytes (`HandoffIn`), `JCS({"issuer_agent_id", "subject_agent_id", "child_scope_id"})` (`HandoffOut`), `JCS(payload)` (`ResultReturn`), or `IntentDraft.payload_sha256` (`INDETERMINATE`).
    *   `application/kest-approval+jws`: Signed by `approval_signers`; expired iff `now_utc > exp` (`MANIFEST_EXPIRED`); consumed only on committed `ALLOW` or `ShadowAllow`, never on `DENY` or store error.
*   **Two-Action Org Cedar `4.15.0` Schema (`namespace Kest`, Stage 2 Only):**
    All 7 kernel invariants execute directly in Stage 1B pure Rust (`invariants.rs`) per Architecture §4—never generated as Cedar policies. Stage 2 validates org `.cedar` policies against this two-action schema (`ToolCall` `principal` uses `Kest::Agent::<local_agent_id>`):
    ```cedarschema
    namespace Kest {
      type Session = {
        is_locked: Bool,
        taints: Set<String>,
      };
      entity Agent = {
        agent_id: String,
      };
      entity Tool = {
        tool_id: String,
        egress_class: String,
        mutation_class: String,
        zone_id: String,
        coi_group: String,
      };
      action "ToolCall" appliesTo {
        principal: [Agent],
        resource: [Tool],
        context: {
          session: Session,
          has_valid_approval: Bool,
        }
      };
      action "HandoffOut" appliesTo {
        principal: [Agent],
        resource: [Agent],
        context: {
          session: Session,
          remaining_depth: Long,
        }
      };
    }
    ```
    Unscoped tools set `zone_id = ""` and `coi_group = ""`. Org policy bundles must include explicit `permit` rules for allowed `HandoffOut` sub-agent spawns (`CEDAR_DEFAULT_DENY` otherwise).
*   **Exact Edge Rules (`zone_extract.rs`, `quarantine.rs`, `engine.rs`):**
    *   `ToolCall` `TwoPhase` pre-call check extracts RFC 6901 `request_arg_pointer` (must start with `/`, zero `*`). If missing/unmapped and `require_precall_scope == true` -> `MANIFEST_CEILING_EXCEEDED`. Host transport adapters pass `normalized_request_sha256: Some(sha256)` computed via `compute_http_request_sha256` / `compute_mcp_request_sha256` (`None` yields `""` for local non-transport tools; `KestAsyncTransport` requires non-empty matching `bound_request_sha256`). Pre-dispatch `worst_zones` for `inflight_intents` equals `[pre_scoped_zone]` when scoped, or the deduplicated sorted list of `zone_mode.zone_map` values when unscoped (`Static` uses `[zone]`). Pre-dispatch `DENY` leaves `added_scope_taints` empty.
    *   `ToolResponseInspect` (`TwoPhase` post-response): bundle load requires `pointer` starting with `/` and at most one `*` segment (`MANIFEST_SIGNATURE_INVALID` otherwise). Non-UTF-8, non-JSON, or a missing/non-array container preceding `*` fails closed (`UNTAGGED_MULTITENANT_RESPONSE` + `lock_session = true`). Empty arrays (`[]`) pass **only** when `pre_scoped_zone.is_some()`. Any returned item with missing, `null`, non-string, or unmapped field fails closed (`UNTAGGED_MULTITENANT_RESPONSE` + `lock_session = true`). Mismatched `pre_scoped_zone`, heterogeneous zones, or `coi_locks` conflict triggers `POST_RESPONSE_ZONE_VIOLATION` + `lock_session = true` (`enforce`) or `SHADOW_WOULD_DENY` (`shadow`).
    *   `QuarantineSchema` Compiler (`quarantine.rs`): Parses standard **JSON Schema Draft 2020-12** subset into a closed Rust AST, rejecting unsupported keywords (`$ref`, `oneOf`, `anyOf`, `allOf`, open objects) or unconstrained strings with `UNSAFE_QUARANTINE_SCHEMA`:
        *   Scalars: `boolean`; `integer` / `number` (mandatory finite `minimum` & `maximum`); `string` with `enum` (`1..=64` non-empty values `<= 64` bytes) or anchored `pattern` (`^...$`, `<= 64` chars, excluding trivial wildcards `^.*$`/`^.+$`, runtime value `<= 256` bytes).
        *   Containers (`depth <= 4`): `array` with homogeneous `items` + `maxItems` (`1..=32`); `object` with mandatory `additionalProperties: false`, explicit `properties`, and optional `required`.
    *   `ResultReturn` & Ephemeral `HandoffOut`: Validating `ResultReturn` verifies `scope_parents[child_scope_id] == Some(parent_scope_id)`, checks `scope_limits[child_scope_id].effective_limits.allowed_egress_classes == ["none"]`, validates `quarantine_schema_id` against `scope_limits[parent_scope_id].effective_limits.allowed_quarantine_schemas`, and checks `manifest.agents[parent_limits.agent_id]` session count/byte caps (`UPWARD_TAINT_REJECTED` on failure). Ephemeral `HandoffOut` requires `subject_agent_id: None` + `ephemeral_bounds: Some(...)` (both `Some` or both `None` -> `MANIFEST_CEILING_EXCEEDED`), intersects `scope_limits[parent_scope_id].effective_limits ∩ ephemeral_bounds`, derives canonical subject `"ephemeral:<issuer_agent_id>:<child_scope_id>"`, decrements `remaining_depth` by `1`, sets `allow_ephemeral_children = false`, and enforces `<= 2048`-byte JWS limit.
*   **Pure-Data Kernel Event Contracts (`types.rs` & `engine.rs`):**
    *   `ScopeLimitRecord`: `{ agent_id: String, effective_limits: EffectiveLimits, remaining_depth: u8 }` (populated on genesis from `manifest.agents[local_agent_id]`).
    *   `SessionSnapshot`: `{ local_agent_id: String, session_id: String, scope_id: String, tip_hash: String, state_version: u64, pinned_manifest_digest: String, pinned_policy_digest: String, pinned_bundle_epoch: u64, is_locked: bool, scope_taints: BTreeMap<String, BTreeMap<String, u64>>, scope_parents: BTreeMap<String, Option<String>>, scope_limits: BTreeMap<String, ScopeLimitRecord>, coi_locks: BTreeMap<String, String>, observed_zones: Vec<String>, quarantined_returns: u32, quarantined_return_bytes: usize }`.
    *   `KernelEvent` (`#[serde(tag = "kind")]`):
        *   `ToolCall { entry_id, scope_id, tool_id, args_json, target_aud, normalized_request_sha256: Option<String> }`
        *   `ToolResponseInspect { entry_id, scope_id, tool_id, pre_scoped_zone: Option<String>, response_bytes: Vec<u8> }`
        *   `HandoffOut { entry_id, issuer_agent_id, signer_kid, signer_alg, parent_scope_id, child_scope_id, subject_agent_id: Option<String>, ephemeral_bounds: Option<EphemeralBounds>, ttl_seconds: i64 }`
        *   `HandoffIn { entry_id, target_aud, expected_pop_sha256, lineage_jws, local_charter_limits: EffectiveLimits }`
        *   `ResultReturn { entry_id, parent_scope_id, child_scope_id, quarantine_schema_id: Option<String>, payload_json: Option<serde_json::Value> }`
    *   `RawProofs`: `{ pop_jws: Option<String>, approval_jws: Option<String>, max_bundle_epoch: u64, max_revocation_epoch: u64, pop_jti_consumed: bool, approval_jti_consumed: bool }`.
    *   `KernelEffect`: `{ decision: KernelDecision, denial_code: Option<DenialCode>, matched_cedar_rule_ids: Vec<String>, intent_draft: Option<IntentDraft>, permit_spec: Option<ExecutionPermitSpec>, lineage_claims_out_json: Option<String>, state_mutations: StateMutations, consumed_pop_jti: Option<(String, i64)>, consumed_approval_jti: Option<(String, i64)> }`.
        *   `IntentDraft`: `{ entry_id, scope_id, tool_id, zone_id: Option<String>, payload_sha256, worst_taints: Vec<String>, worst_zones: Vec<String> }`.
        *   `StateMutations`: `{ added_scope_taints: BTreeMap<String, Vec<String>>, new_scope_parents: BTreeMap<String, Option<String>>, new_scope_limits: BTreeMap<String, ScopeLimitRecord>, added_coi_locks: BTreeMap<String, String>, added_observed_zones: Vec<String>, lock_session: bool, increment_quarantined_returns: u32, increment_quarantined_bytes: usize }`.

#### 3. PyO3 `0.30.1` FFI Surface (`crates/kest-py`)
*   Frozen Python classes (`#[pyclass(frozen)]`) exported under `kest_kernel._kest_kernel`:
    *   `DenialCode`: `#[pyclass(eq, eq_int, frozen)]` enum matching all 33 variants (`value: str`, `__str__`, `from_str(code: str) -> DenialCode`; 30 in `v2.0`–`v2.2`, plus `RECEIPT_MISSING`, `RECEIPT_VERIFICATION_FAILED`, and `STATELESS_STORE_REQUIRED` in `v2.3`).
    *   `ExecutionPermitSpec`: `{ permit_id: str, session_id: str, scope_id: str, tool_id: str, bound_request_sha256: str, allow_private_egress: bool, max_response_bytes: int, expires_at_utc: int }`.
    *   `KernelEffect`: `{ decision: str, denial_code: DenialCode | None, matched_cedar_rule_ids: list[str], intent_draft_json: str | None, permit_spec: ExecutionPermitSpec | None, lineage_claims_out_json: str | None, state_mutations_json: str, consumed_pop_jti: tuple[str, int] | None, consumed_approval_jti: tuple[str, int] | None }`.
    *   `CompiledBundle`: `from_bundles(trust_bundle_json: str, manifest_jws: str, policy_jws: str, now_utc: int) -> CompiledBundle`; `evaluate(now_utc: int, session_snapshot_json: str, event_json: str, raw_proofs_json: str) -> KernelEffect` (releases the Python GIL via `py.detach`); read-only properties/helpers `{ bundle_epoch: int, revocation_epoch: int, manifest_digest: str, policy_digest: str, charter_effective_limits_json(agent_id: str) -> str }`.
*   Module-level functions (`_kest_kernel.pyi`):
    *   `generate_keypair(alg: str = "EdDSA") -> tuple[str, str]` — returns `(private_pkcs8_pem, public_jwk_json)`.
    *   `sign_jws_jcs(typ: str, kid: str, alg: str, private_pkcs8_pem: str, payload_json: str) -> str`
    *   `canonicalize_jcs(payload_json: str) -> bytes`
    *   `compute_http_request_sha256(method: str, origin: str, path_query: str, body_bytes: bytes) -> str`
    *   `compute_mcp_request_sha256(method: str, target: str, params_json: str) -> str`
    *   `verify_manifest_only(trust_bundle_json: str, manifest_jws: str, now_utc: int) -> str` — validates manifest standalone for `kest manifest verify`, returning JSON `{ "valid": bool, "bundle_epoch": int | None, "revocation_epoch": int | None, "agents": { "<agent_id>": { "enforcement_mode": str, "shadow_expires_at": int | None } }, "error_code": str | None }`.
    *   `verify_ledger_chain(trust_bundle_json: str, ledger_entries_jws: list[str], witness_entries_jws: list[list[str]], allow_archived_prefix: bool = False) -> str` — releases the Python GIL via `py.detach`, validates every entry signature (`created_at_utc <= signer.not_after`), DAG links (delegating to `verify_ledger_chain_with_options`), and witness tails, returning JSON `{ "merkle_verified": bool, "verified_entries": int, "indeterminate_entries": int, "sessions_verified": int, "witness_checks": [{ "peer_ledger": str | None, "session_id": str, "witnessed_entry_id": str, "verified": bool, "reason": str | None }], "failures": [{ "session_id": str, "entry_id": str, "seq": int, "reason": str }] }`.
    *   `verify_segment_meta(trust_bundle_json: str, segment_meta_jws: str) -> str` — releases the Python GIL via `py.detach`, verifies `application/kest-segment-meta+jws` against `TrustBundle.ledger_verifiers`, and returns JSON-serialized 16-field `SegmentMetaClaims` (see [`sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md)).

#### 4. Python SDK Protocols, SQLite WAL Driver & Boundary Adapters (`packages/kest-runtime`)
*   **Internal I/O Scope (`kest_runtime/_internal_io.py`):** Defines `_KEST_INTERNAL_IO: ContextVar[bool] = ContextVar("_KEST_INTERNAL_IO", default=False)` and `@contextmanager def internal_io_scope() -> Iterator[None]` wrapping SQLite store and OTel exporter calls (`TID251` bans direct import of `_internal_io` outside `kest_runtime`; `runtime_tripwire` exempts egress while `_KEST_INTERNAL_IO.get()` is `True`).
*   **Errors & Permits (`errors.py`, `permit.py`):**
    *   `KestDeniedError(Exception)`: attributes `code: DenialCode`, `entry_id: str`, `trace_id: str`, `llm_message: Literal["CAPABILITY_UNAVAILABLE"] = "CAPABILITY_UNAVAILABLE"`.
    *   `ExecutionPermit`: states `Issued -> Dispatching -> Retired`, bound to `_ACTIVE_PERMIT: ContextVar[ExecutionPermit | None]`; `mark_intent_flushed(entry_id: str) -> None` and `transition_dispatching() -> None` / `retire() -> None`. Calling `KestAsyncTransport` without an active `Issued` permit raises `KestDeniedError(DenialCode.EXECUTION_PERMIT_MISSING, entry_id="", trace_id=...)`.
*   **SQLite Driver & Concurrency (`stores/sqlite_store.py`):**
    *   Executes synchronous stdlib `sqlite3` operations on a serialized single-writer worker off the async event loop (guarded by an `asyncio.Lock`), opening connections in manual transaction mode with `WAL`, `busy_timeout = 5000`, `synchronous = NORMAL` (configurable `FULL`), and `foreign_keys = ON`, wrapping atomic commits in explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`.
    *   Implements Architecture §5 DDL (including `scope_limits_json`) and 5-step lease-aware commit flow under `CoalescedCommitCoordinator`: genesis defaults `state_version = 0`, `next_seq = 0`, `is_locked = 0`, `session_ttl_seconds = 86400`, `lease_ttl_seconds = 30`, and runtime `max_concurrent_response_buffer_bytes = 33554432` (`32 MiB`).
*   **PostgreSQL Async Store & Pure State-Machine Helpers (`v2.2` Spec 1 — [`postgres-coalesced-store.md`](./postgres-coalesced-store.md)):**
    *   `stores/postgres_store.py` (`PostgresCoalescedStore`, `backend_name = "postgres"`), `stores/_postgres_schema.py` (9 schema-qualified tables, `POSTGRES_SCHEMA_VERSION = 1`, `validate_pg_schema_name`, `render_postgres_schema_sql` with commented 3-role grants and `current_user` / `kest_verifier_select_*` RLS templates), and `stores/_scrub.py` (`scrub_store_error`, re-exported as `scrub_tailer_error` in `stores/siem.py`).
    *   `stores/_engine.py` extracts 4 pure helpers (`check_optional_row_cap_pure`, `check_unseen_session_admission_pure`, `hydrate_new_stored_session_pure`, `plan_expired_lease_recovery_pure`), changes `TxBackend.delete_inflight(entry_id) -> int` (raising `EXECUTION_PERMIT_MISSING` when `state is None` or `0` rows deleted in `tx_commit_post_response`), and includes all unresolved peer `inflight_intents` (`r.entry_id != intent_entry_id`) in post-response Chinese Wall checks.
    *   `stores/base.py` exports `PruneResult` and documents `backend_name: str` (`"sqlite"`, `"postgres"`, `"memory"`, fallback `"unknown"`).
*   **Async Python Protocols (`stores/base.py`, `coordinator.py`, `identity/base.py`, `runtime.py`, `session.py`):**
    *   `EntrySigner`: `Callable[[LedgerSignInput], str]` invoked inside `SessionStateStore` `BEGIN IMMEDIATE` transactions only after `INDETERMINATE` recovery and `seq`/`parent_hashes` allocation (so parallel fan-out and crash recovery never produce stale `seq` or broken Merkle links; `KestRuntime` constructs it from `ledger_signer` + `sign_jws_jcs`). `LedgerSignInput` fields: `{ entry_id: str, session_id: str, scope_id: str, seq: int, parent_hashes: list[str], event_kind: str, action_kind: str, denial_code: str | None, tool_id: str | None, zone_id: str | None, bundle_epoch: int, manifest_digest: str, enforcement_mode: str, matched_cedar_rule_ids: list[str], payload_sha256: str, approval_jti: str | None, approver_kid: str | None, witnessed_peer: dict[str, str] | None, created_at_utc: int }`.
    *   `SessionStateStore` ([`stores/base.py`](../../packages/kest-runtime/src/kest_runtime/stores/base.py)):
        *   `async def get_snapshot(self, session_id: str, scope_id: str, now_utc: int, *, session_ttl_seconds: int | None = None, allow_unseen_handoff: bool = False) -> SessionSnapshotData | None`
        *   `async def get_epoch_watermarks(self) -> tuple[int, int]`
        *   `async def commit_precall_reservation(self, snapshot: SessionSnapshotData, effect: KernelEffect, entry_signer: EntrySigner, now_utc: int, *, entry_id: str, scope_id: str, tool_id: str, payload_sha256: str, bundle_epoch: int, revocation_epoch: int, manifest_digest: str, enforcement_mode: str, egress_or_mutation: bool, zone_to_coi: dict[str, str], approval_jti: str | None = None, approver_kid: str | None = None, trace_id: str = "") -> CommitResult`
        *   `async def commit_post_response(self, session_id: str, scope_id: str, intent_entry_id: str, outcome_entry_id: str, tool_id: str, action_kind: str, effect: KernelEffect, entry_signer: EntrySigner, now_utc: int, *, payload_sha256: str, bundle_epoch: int, manifest_digest: str, enforcement_mode: str, zone_to_coi: dict[str, str], trace_id: str = "") -> CommitResult`
        *   `async def commit_handoff_or_return(self, snapshot: SessionSnapshotData, effect: KernelEffect, entry_signer: EntrySigner, now_utc: int, *, entry_id: str, scope_id: str, action_kind: str, payload_sha256: str, bundle_epoch: int, revocation_epoch: int, manifest_digest: str, enforcement_mode: str, zone_to_coi: dict[str, str], extra_parent_hashes: list[str] | None = None, witnessed_peer: dict[str, str] | None = None, trace_id: str = "", max_quarantined_returns: int | None = None, max_quarantined_return_bytes: int | None = None, lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None) -> tuple[CommitResult, Any, str | None]`
        *   `async def update_epoch_watermarks(self, max_bundle_epoch: int, max_revocation_epoch: int, now_utc: int) -> None`
    *   `LineageStore`:
        *   `async def append_entry(self, record: LedgerRecord) -> None`
        *   `async def read_session_entries(self, session_id: str, limit: int | None = None) -> list[LedgerRecord]`
    *   `CommitCoordinator` ([`coordinator.py`](../../packages/kest-runtime/src/kest_runtime/coordinator.py); `CoalescedCommitCoordinator` in `v2.0`; protocol boundary preserved for `v2.1+`):
        *   `async def execute_tool_call(self, ring: BundleRing, local_agent_id: str, session: KestSession, tool_id: str, args: dict[str, Any], target_aud: str, entry_signer: EntrySigner, normalized_request_sha256: str | None = None, approval_jws: str | None = None, pop_jws: str | None = None, now_utc: int = 0, telemetry: KestTelemetry | None = None, response_inspector_factory: Any = None) -> ToolCallPermitContext`
        *   `async def commit_tool_response(self, bundle: CompiledBundle, meta: BundleMetadata, session: KestSession, permit: ExecutionPermit, tool_id: str, entry_signer: EntrySigner, response_bytes: bytes, now_utc: int = 0, telemetry: KestTelemetry | None = None, local_agent_id: str = "", pre_scoped_zone: str | None = None) -> ResponseGateResult`
        *   `async def commit_handoff_out(self, ring: BundleRing, local_agent_id: str, session: KestSession, child_scope_id: str, entry_signer: EntrySigner, lineage_signer: SignerConfig, subject_agent_id: str | None = None, ephemeral_bounds: dict[str, Any] | None = None, now_utc: int = 0, telemetry: KestTelemetry | None = None) -> str`
        *   `async def commit_handoff_in(self, ring: BundleRing, local_agent_id: str, target_aud: str, request_sha256: str, lineage_jws: str, pop_jws: str, entry_signer: EntrySigner, now_utc: int = 0, telemetry: KestTelemetry | None = None) -> KestSession`
        *   `async def commit_result_return(self, ring: BundleRing, local_agent_id: str, session: KestSession, parent_scope_id: str, quarantine_schema_id: str | None, payload: dict[str, Any] | None, entry_signer: EntrySigner, now_utc: int = 0, telemetry: KestTelemetry | None = None) -> CommitResult`
    *   `IdentityVerifier` (outbound PoP signing only; pure-Rust Stage 1A verifies PoP):
        *   `async def sign_pop(self, agent_id: str, aud: str, manifest_digest: str, request_sha256: str, now_utc: int) -> str`
    *   `KestRuntime`:
        *   `@classmethod def from_bundle(cls, trust_bundle_json: str, manifest_jws: str, policy_jws: str, *, agent_id: str, workload_signer: SignerConfig, ledger_signer: SignerConfig, coordinator: CommitCoordinator, identity_verifier: IdentityVerifier | None = None, previous_manifest_jws: str | None = None, previous_policy_jws: str | None = None, clock: Callable[[], int] | None = None, worker_instance_id: str = ..., max_concurrent_response_buffer_bytes: int = 33_554_432, telemetry: KestTelemetry | None = None, bind_store_identity: bool = True) -> KestRuntime` (forwards raw `clock=clock`—`None` when omitted—to `store.configure_identity(...)` so `PostgresCoalescedStore` uses server `clock_timestamp()` as clock authority)
        *   `def reload_bundle(self, manifest_jws: str, policy_jws: str) -> None` (rotates 2-slot `BundleRing`, evicting `previous` immediately when `revocation_epoch` increases)
        *   `def new_session(self, session_id: str | None = None) -> KestSession`
        *   `def guard(self, session: KestSession, tool_id: str, args: dict[str, Any], *, target_aud: str = "local", normalized_request_sha256: str | None = None, approval_jws: str | None = None) -> AsyncContextManager[ExecutionPermit]`
        *   `async def handoff_out(self, session: KestSession, *, child_scope_id: str, subject_agent_id: str | None = None, ephemeral_bounds: dict[str, Any] | None = None) -> str`
        *   `async def handoff_in(self, *, target_aud: str, request_sha256: str, lineage_jws: str, pop_jws: str) -> KestSession`
        *   `async def result_return(self, child_session: KestSession, *, parent_scope_id: str, quarantine_schema_id: str | None = None, payload: dict[str, Any] | None = None) -> None`
        *   `def freeze_initial_tools(self, session: KestSession, tools: Sequence[ToolSpec]) -> tuple[ToolSpec, ...]`
*   **Boundary Adapters (`packages/kest-runtime/src/kest_runtime/adapters/*.py`):**
    *   `httpx_transport.py`: `KestAsyncTransport(httpx.AsyncBaseTransport)` + `create_kest_async_client(runtime: KestRuntime, **kwargs) -> httpx.AsyncClient` (`follow_redirects=False` default), checks `ExecutionPermit.bound_request_sha256 == compute_http_request_sha256(...)` on entry, retires `ExecutionPermit` on first response in `try/finally` blocking `3xx` auto-redirects, validates DNS pre-pool-lookup, isolates two `httpcore.AsyncConnectionPool`s by `allow_private_egress`, accepts injectable `inner_transport`/`resolver`, and enforces SSRF blocklist + response byte caps via `contextvars`.
    *   `mcp_v2.py`: wraps `mcp.server.mcpserver.MCPServer` / `FastMCP` (`mcp >= 2.0`) tool/resource dispatchers (`wrap_fastmcp_server(server, runtime, ...)` and `KestMcpClient`), propagates/verifies paired `Kest-Lineage` and `Kest-PoP` across HTTP headers and `params._meta`, strips Kest `_meta` keys prior to hashing `request_sha256`, enforces `Mcp-Method`/`Mcp-Name`, and rejects JSON-RPC batches (`MCP_HEADER_BODY_MISMATCH`).
    *   `fastapi.py`: `KestMiddleware(app, *, runtime: KestRuntime, header_prefix: str = "Kest-", session_resolver: Callable[[dict[str, Any]], KestSession] | None = None)` initializes eagerly on startup, binds `KestSession` via `contextvars`, and maps `KestDeniedError` to HTTP `403` JSON `{ "error": "CAPABILITY_UNAVAILABLE", "denial_code": err.code.value, "entry_id": err.entry_id, "trace_id": err.trace_id }`.
    *   `langgraph.py`: `LineageState` `TypedDict`, synchronous `Lineage.merge(left: LineageState, right: LineageState) -> LineageState`, and `KestToolNode(runtime, tools)` dispatching async `asyncio.gather(..., context=copy_context())`.

#### 5. `packages/kest-devtools` CLI Schemas, Audit Tooling & Customer Skills
*   **CLI Flags, Exit Codes (`0` pass, `1` violation/denial, `2` usage/IO error) & JSON Schemas:**
    *   `kest dev-keygen --out <dir> [--bundle-id <id>] [--sign-dir <template_dir>]`: writes `trust_bundle.json`, `workload_priv.pem`, `manifest_signer_priv.pem`, `policy_signer_priv.pem`, `approval_signer_priv.pem`, and `ledger_verifier_priv.pem` (`EdDSA`, `365d` `not_after`); when `--sign-dir` is given, signs `manifest.json` -> `manifest.jws` and `policy.cedar` -> `policy.jws` (reading `bundle_epoch`, `revocation_epoch`, `exp` from `manifest.json` and ignoring pre-existing `.jws` files).
    *   `kest verify` (`--ledger <path>...` | `--pg-dsn-env <ENV>` | `--jsonl <path>` plus optional `--schema`, `--session-state-jsonl`, `--unpersisted-heads-jsonl`, `--witness-ledger`, `--witness-pg-dsn-env`, `--witness-schema`, `--witness-jsonl`, `--witness-agent-id`, `--agent-id`, `--session-id`, `--since`, `--until`, `--allow-archived-prefix`, `--trust-bundle <path>`, `--json`): calls `verify_ledger_chain(...)` (accepting repeatable `--ledger` files or rotated directories, read-only PostgreSQL `REPEATABLE READ READ ONLY`, or seekable JSONL exports) and emits the exact JSON summary plus `segments_verified`, `segment_chain_verified` (`True`/`False`/`None`), `archived_prefix_sessions`, and `completeness_scope` (`"intra_session_only" | "active_heads_checked"`; `INDETERMINATE` records are counted in `indeterminate_entries` and do not fail chain verification if validly signed and chained; exits `0` when `merkle_verified == true` and every witness check passes, else `1`).
    *   `kest explain` (`--ledger <path>...` | `--pg-dsn-env <ENV>` | `--jsonl <path>`, `--session-id <id>`, optional `--schema`, `--session-state-jsonl`, `--agent-id`, `--limit <n>`, `--allow-archived-prefix`, `--trust-bundle <path>`, `--json`): accepts repeatable `--ledger` files, rotated directories, read-only PostgreSQL, or seekable JSONL and emits `{ "session_id": str, "events": [{ "entry_id": str, "seq": int, "event_kind": str, "action_kind": str, "tool_id": str | None, "zone_id": str | None, "denial_code": str | None, "matched_cedar_rule_ids": list[str], "bundle_epoch": int, "approval_jti": str | None }], "causal_summary": { "first_untrusted_entry_id": str | None, "locked_coi_groups": dict[str, str], "denied_entry_id": str | None, "denial_code": str | None, "bundle_epoch_changes": list[{ "seq": int, "from_epoch": int, "to_epoch": int }], "session_state_complete": bool } }`.
    *   `kest db schema --backend postgres [--schema kest] [--partitioned]`: prints idempotent PostgreSQL `14+` DDL, `kest_schema_version`, commented 3-role least-privilege grants, and commented `current_user` / `kest_verifier_select_*` RLS templates to stdout (rejects `--backend sqlite` with exit `2`).
    *   `kest manifest verify --manifest <path> [--policy <path>] [--agent <agent_id>] --trust-bundle <path> --json`: invokes `verify_manifest_only` (or `CompiledBundle.from_bundles` when `--policy` is given) and emits `{ "valid": bool, "bundle_epoch": int | None, "revocation_epoch": int | None, "agents": { "<agent_id>": { "enforcement_mode": str, "shadow_expires_at": int | None } }, "error_code": str | None }`.
    *   `kest skills install --harness {antigravity|claude|cursor|codex} --dest <repo_root> [--force]`: copies skills from `packages/kest-devtools/skills/` into `<dest>/.agents/skills/` (`antigravity`), `<dest>/.codex/skills/` (`codex`), `<dest>/.claude/skills/` (`claude`), or `<dest>/.cursor/skills/` (`cursor`) without symlinks, writing `skills-checksums.sha256` (exit `2` on unforced overwrite).
    *   `kest policy check --base <signed_dir> --candidate <draft_dir> --fixtures <file_or_dir> --trust-bundle <path> [--out <diff_path>] --json`: computes Manifest JSON set diff (`added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules` flagging new `permit` rules or removed/`forbid -> permit` flipped rules) in Python, wraps unsigned `--candidate` (`manifest.json` + `policy.cedar`) in an ephemeral in-memory keypair signature (`generate_keypair` + `sign_jws_jcs`) before calling `CompiledBundle.from_bundles`, replays `fixtures.json` (`list[{ "fixture_id": str, "session_snapshot": dict, "event": dict, "raw_proofs": dict, "expected_decision": "Allow"|"ShadowAllow"|"Deny" }]`) via `CompiledBundle.evaluate`, writes `kest-policy-diff.json` (`{ "base_bundle_epoch": int, "candidate_bundle_epoch": int, "added_tools": list[str], "added_zones": list[str], "added_egress_classes": list[str], "added_mutation_classes": list[str], "increased_max_depth": bool, "widened_cedar_rules": list[str], "fixture_results": list[{ "fixture_id": str, "expected_decision": str, "actual_decision": str, "denial_code": str | None, "regressed": bool }] }`), prints summary JSON, and exits `1` on any `DENY -> ALLOW` regression.
    *   `kest audit static --target <dir> --manifest <path> --policy <path> [--inventory <path>] [--trust-bundle <path>] --json`: accepts unsigned `.json`/`.cedar` drafts (signed in memory with ephemeral keys for Cedar validation) or signed `.jws` files (`--trust-bundle` required when auditing `.jws`); runs Ruff (`BLE001`, `S110`, `TID251` banning `urllib`/`requests`/`aiohttp`/`socket`/`subprocess`/`os.system`/raw `httpx.AsyncClient`/`_internal_io`) populating `fail_open_excepts` directly from `BLE001`/`S110`; flags unwrapped `FastMCP`/`ToolNode`/`httpx.AsyncClient` handlers, `"*"` wildcards, missing `max_depth`, and unguarded `permit` rules (Cedar `permit` granting `privileged_mutation` without `context.has_valid_approval` or `egress_class != "none"` while tainted with `untrusted_input`); writes `kest-inventory.json` (`{ "tools": list[{ "tool_id": str, "handler_symbol": str, "file": str, "line": int, "wrapped": bool }] }`) and stdout JSON `{ "unwrapped_tools": int, "unclassified_tools": int, "wildcard_findings": list[str], "fail_open_excepts": list[dict], "unguarded_permits": list[str], "missing_max_depth": list[str], "findings": list[{ "code": str, "file": str, "line": int, "message": str }] }`.
    *   `kest audit runtime -- <pytest_args...>`: invokes `pytest -p kest_devtools.audit.runtime_tripwire`; `pytest_configure` installs one process `sys.addaudithook` (`urllib.Request`, `http.client.connect`, `socket.connect`, `subprocess.Popen`, `os.posix_spawn`, `os.system`) plus event-loop/Proactor socket and `httpcore` hooks gated by process-wide `_ACTIVE_TEST_DEPTH: int` + `threading.local()` (so worker threads cannot bypass), enabled only inside `pytest_runtest_call`, reading `_ACTIVE_PERMIT` and `_KEST_INTERNAL_IO` from `kest_runtime` (exempting `_internal_io` and stdlib `socketpair()`/`_make_self_pipe` init) and failing with `EXECUTION_PERMIT_MISSING (<file>:<line>)` on unpermitted egress; `UJ-DEV-04` multi-turn session-reset probes run as a caller-authored `pytest` negative boundary test under the tripwire plugin ([`runtime_tripwire.py`](../../packages/kest-devtools/src/kest_devtools/audit/runtime_tripwire.py)).
*   **Customer Skill Validator (`packages/kest-devtools/scripts/validate_skills.py`):** Validates YAML frontmatter, `name == dirname`, `description <= 1024` chars, `< 12 KB` / `<= 300 lines` target (`> 24 KB` or `> 500 lines` fails), relative links across `SKILL.md` and `references/*.md`, zero `.sh` scripts, and runs via `proto run moon -- run kest-devtools:validate-skills`.

---

### Per-Phase Write Allowlist (`Create` / `Modify` / `Delete`) & Deliverables

*   **Phase 0 — Workspace, Toolchain, CI & Repo Governance:**
    *   `Create`: `Cargo.toml`, `Cargo.lock`, `pyproject.toml`, `uv.lock`.
    *   `Modify`: `.moon/workspace.yml`, `.moon/toolchains.yml`, `.moon/tasks/rust.yml`, `.moon/tasks/python.yml`, `moon.yml`, `.github/workflows/ci.yml`, `README.md`, `AGENTS.md`, `concepts_brief.md` (supersession notice), `docs/designs/kest-v2-architecture.md` (promoted implementation baseline), `docs/designs/README.md`, `docs/designs/kest-v2-user-journeys.md` (`UJ-DEV-01`, `UJ-RES-05` `commit_precall_reservation`, `UJ-OPS-05` `consumed_jtis`; keeping `UJ-RES-08` intact), `.agents/rules/architecture.md`, `.agents/rules/security-invariants.md`, `.agents/rules/testing.md`, `.agents/rules/documentation.md`, `.agents/agents/critic-auditor.md`, `.agents/skills/proto-moon/SKILL.md`, `.agents/skills/kest-v2-architecture/SKILL.md`, `.agents/skills/actor-critic-review/SKILL.md`, `.agents/skills/tdd-verification/SKILL.md` (adding `metadata:\n  internal: "true"` to all 4 skills), `.github/copilot-instructions.md`, `.cursor/rules/kest.mdc`, `.windsurf/rules/kest.md`, `.clinerules/kest.md`.
*   **Phase 1A — Pure-Data Rust Kernel (`crates/kest-kernel`):**
    *   `Modify`: `Cargo.toml` (add `"crates/kest-kernel"`), `Cargo.lock`, `moon.yml` (add `check-kernel-no-io`), `.github/workflows/ci.yml` (enable Rust checks, `latency_slo`, `llvm-tools-preview`, `cargo-llvm-cov` `>= 90%`).
    *   `Create`: `crates/kest-kernel/Cargo.toml`, `crates/kest-kernel/clippy.toml`, `crates/kest-kernel/moon.yml`, `crates/kest-kernel/src/{lib,types,jcs,crypto,manifest,quarantine,zone_extract,invariants,engine,ledger}.rs`, `crates/kest-kernel/tests/{golden_vectors,latency_slo,edge_cases}.rs`, `crates/kest-kernel/fixtures/golden_vectors/{01_jcs_canonical,02_jws_typ_separation,03_pop_http_mcp_vectors,04_manifest_narrowing,05_rust_invariants_and_cedar,06_two_phase_zone_extract,07_quarantine_schema,08_approval_receipts,09_shadow_and_epochs,10_ledger_hash_dag}.json`.
*   **Phase 1B — PyO3 FFI Bindings (`crates/kest-py`):**
    *   `Modify`: `Cargo.toml` (`"crates/kest-py"`), `Cargo.lock`, `pyproject.toml` (`"crates/kest-py"`), `uv.lock`, `.github/workflows/ci.yml` (CPython `3.11`/`3.15` wheel + GIL checks).
    *   `Create`: `crates/kest-py/{Cargo.toml,pyproject.toml,moon.yml}`, `crates/kest-py/src/{lib,types}.rs`, `crates/kest-py/python/kest_kernel/{__init__.py,py.typed,_kest_kernel.pyi}`, `crates/kest-py/tests/{test_bindings.py,test_gil_concurrency.py}`.
*   **Phase 1C — Production Python SDK (`packages/kest-runtime`) & M1 BDD Suite:**
    *   `Modify`: `pyproject.toml` (`"packages/kest-runtime"`), `uv.lock`, `.github/workflows/ci.yml` (`>= 85%` `kest-runtime` coverage).
    *   `Create`: `packages/kest-runtime/{pyproject.toml,moon.yml}`, `packages/kest-runtime/src/kest_runtime/{__init__.py,py.typed,_internal_io.py,runtime.py,session.py,permit.py,coordinator.py,errors.py,otel.py,steering.py}`, `packages/kest-runtime/src/kest_runtime/stores/{__init__.py,base.py,_engine.py,memory.py,sqlite_store.py}`, `packages/kest-runtime/src/kest_runtime/identity/{__init__.py,base.py,pop.py}`, `packages/kest-runtime/src/kest_runtime/adapters/{__init__.py,httpx_transport.py,mcp_v2.py,fastapi.py,langgraph.py}`, `packages/kest-runtime/tests/{test_runtime_unit.py,test_sqlite_wal.py,test_ssrf_and_mcp.py}`, `tests/bdd/{conftest.py,test_uj_dev_m1.py,test_uj_sec_m1.py,test_uj_res_m1.py,test_uj_ops_m1.py,test_uj_aud_m1.py}`.
*   **Phase 1D — M1 DevTools CLI, Unsigned Templates, Ledger Skill & E2E Examples:**
    *   `Modify`: `pyproject.toml` (`packages/kest-devtools`, `examples/research-agent` adding `deepagents>=0.7`, `examples/devsecops-agent`), `uv.lock`, `moon.yml` (`bdd-m1`), `.github/workflows/ci.yml` (`bdd-m1`, `validate-skills`, E2E suites).
    *   `Create`: `packages/kest-devtools/{pyproject.toml,moon.yml}`, `packages/kest-devtools/scripts/validate_skills.py`, `packages/kest-devtools/src/kest_devtools/{__init__.py,py.typed,cli.py,verify.py,explain.py,keygen.py,skills_install.py}`, `packages/kest-devtools/src/kest_devtools/templates/{__init__.py,research/manifest.json,research/policy.cedar,research/fixtures.json,devsecops/manifest.json,devsecops/policy.cedar,devsecops/fixtures.json}` (unsigned starter templates signed locally via `kest dev-keygen --sign-dir`), `packages/kest-devtools/skills/kest-ledger-analyze/SKILL.md`, `packages/kest-devtools/tests/test_cli_m1.py`, `examples/research-agent/{pyproject.toml,moon.yml,emulators.py,app.py,run_e2e.py}`, `examples/devsecops-agent/{pyproject.toml,moon.yml,emulators.py,app.py,run_e2e.py}`.
*   **Phase 2A — M2 Audit Tooling & M2 Red BDD Suite:**
    *   `Modify`: `packages/kest-devtools/src/kest_devtools/cli.py`, `moon.yml` (`bdd-m2`), `.github/workflows/ci.yml` (`bdd-m2`).
    *   `Create`: `packages/kest-devtools/src/kest_devtools/audit/{__init__.py,policy_check.py,static_scan.py,runtime_tripwire.py}`, `packages/kest-devtools/tests/test_audit_m2.py`, `tests/fixtures/sample_unwrapped_app/{app.py,tools.py,manifest.json,policy.cedar,test_app.py}`, `tests/bdd/test_uj_m2_skills.py`.
*   **Phase 2B — M2 Customer Skills (`v2.0.0` Gate):**
    *   `Create`: `packages/kest-devtools/skills/kest-policy-draft/SKILL.md`, `packages/kest-devtools/skills/kest-app-integrate/{SKILL.md,references/fastapi-httpx.md,references/langgraph.md,references/mcp-v2.md}`.
*   **Post-Milestone-2 Packaging, Website, Examples & Release Hardening:**
    *   Added top-level PyPI meta-package [`packages/kest/`](../../packages/kest/) (now `kest==2.2.0`), PyPI version bounds (`>=2.2.0,<3.0.0`) across packages, 4 per-package OIDC Trusted Publishing workflows ([`.github/workflows/release.yml`](../../.github/workflows/release.yml), [`release-kest-kernel.yml`](../../.github/workflows/release-kest-kernel.yml), [`release-kest-runtime.yml`](../../.github/workflows/release-kest-runtime.yml), [`release-kest-devtools.yml`](../../.github/workflows/release-kest-devtools.yml)), security/supply-chain CI ([`.github/workflows/security.yml`](../../.github/workflows/security.yml), [`scorecard.yml`](../../.github/workflows/scorecard.yml), [`.semgrep/kest-security.yml`](../../.semgrep/kest-security.yml), [`deny.toml`](../../deny.toml), [`.gitleaks.toml`](../../.gitleaks.toml)), 9 offline runnable examples ([`examples/README.md`](../../examples/README.md)), the Astro + Starlight `kest.sh` website ([`website/`](../../website/), [`deploy-site.yml`](../../.github/workflows/deploy-site.yml)), and the `kest-monorepo:verify-release-docs-and-examples` pre-release gate ([`moon.yml`](../../moon.yml)).

---

### Incremental Build & Verification Phases (7 Checkpoints)

| Checkpoint | Trigger / Entry Gate | Red Step (Before Domain Code) | Exit Gate Verification Commands |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Branch clean | N/A (workspace alignment) | `proto status`; `proto run moon -- query projects`; `proto run moon -- run kest-monorepo:toolchain-status`; `proto run moon -- run kest-monorepo:validate-workspace`; `proto run moon -- run kest-monorepo:lint-configs`; `proto run moon -- run kest-monorepo:cargo-metadata`; `proto run moon -- run kest-monorepo:uv-lock-check` |
| **Phase 1A** | Phase 0 Green | `crates/kest-kernel/fixtures/golden_vectors/01..10.json` + `tests/{golden_vectors,latency_slo}.rs` fail | `proto run cargo -- test -p kest-kernel`; `proto run cargo -- test -p kest-kernel --release --test latency_slo`; `proto run cargo -- clippy --workspace --all-targets -- -D warnings`; `proto run cargo -- fmt --all -- --check`; `proto run moon -- run kest-monorepo:check-kernel-no-io`; `>= 90%` coverage |
| **Phase 1B** | Phase 1A Green | `crates/kest-py/tests/{test_bindings,test_gil_concurrency}.py` fail | `proto run moon -- run kest-py:install`; `proto run uv -- run maturin build --manifest-path crates/kest-py/Cargo.toml` (`abi3-py311`); `proto run moon -- run kest-py:test`; `proto run moon -- run kest-py:typecheck`; `proto run cargo -- test --workspace` |
| **Phase 1C** | Phase 1B Green | 27 M1 `tests/bdd/test_uj_*_m1.py` scenarios written & observed failing | `proto run moon -- run kest-runtime:test`; `proto run moon -- run kest-runtime:lint`; `proto run moon -- run kest-runtime:format`; `proto run moon -- run kest-runtime:typecheck`; `proto run uv -- run pytest tests/bdd -k "not (UJ_DEV_01 or UJ_AUD_01 or UJ_AUD_02 or UJ_AUD_03)"` (`23/23` runtime subset pass); `>= 85%` coverage |
| **Phase 1D (M1 Freeze)** | Phase 1C Green | `packages/kest-devtools/tests/test_cli_m1.py` fails before CLI code | `proto run moon -- run kest-monorepo:bdd-m1` (`27/27` green); `proto run uv -- run python examples/research-agent/run_e2e.py` & `proto run uv -- run python examples/devsecops-agent/run_e2e.py` exit `0`; `proto run moon -- run kest-devtools:validate-skills`; **Freeze M1 APIs** |
| **Phase 2A** | M1 Frozen | `tests/fixtures/sample_unwrapped_app/*` + `tests/bdd/test_uj_m2_skills.py` (`5` scenarios) fail | `proto run moon -- run kest-devtools:test`; `proto run moon -- run kest-devtools:lint`; `proto run moon -- run kest-devtools:format`; `proto run moon -- run kest-devtools:typecheck` |
| **Phase 2B (`v2.0.0` Gate)** | Phase 2A Green | Verify M2 skill integration against Red `sample_unwrapped_app` | `proto run moon -- run kest-monorepo:bdd-m2` (`5/5` green); combined `32/32` `UJ-*` green (zero skipped/relaxed assertions); `proto run moon -- run kest-devtools:validate-skills`; `proto run moon -- ci` |

---

### 32-Scenario Outside-In BDD Traceability Matrix

Every test in `tests/bdd/` asserts all 5 observable surfaces: **(S1)** LLM receives `"CAPABILITY_UNAVAILABLE"` on deny; **(S2)** caller raises `KestDeniedError(code, entry_id, trace_id)`; **(S3)** OTel span records all 11 mandatory attributes (`kest.entry_id`, `kest.root_hash`, `kest.tip_hash`, `kest.manifest_id`, `kest.bundle_epoch`, `kest.session_seq`, `kest.event_kind`, `kest.decision`, `kest.denial_code`, `kest.enforcement_mode`, plus W3C `trace_id`/`span_id`); **(S4)** signed `kest.db` ledger chains `INTENT`/`OUTCOME`/`DENY`/`INDETERMINATE`, `kest verify --json` exits `0`, zero canary bytes present; **(S5)** `mock_side_effects == 0` on every denied/failed path.

| ID | Scenario Title | Phase | Target Test File | Expected Outcomes & Denial Codes |
| :--- | :--- | :---: | :--- | :--- |
| `UJ-DEV-01` | 15-Minute Local POC Starter Templates | 1D | `tests/bdd/test_uj_dev_m1.py` | Starter attack blocked (`side_effects == 0`); `kest verify --json` & `kest explain --json` exit `0`. |
| `UJ-DEV-02` | `kest-app-integrate` Wrapping Existing Repo | 2A/2B | `tests/bdd/test_uj_m2_skills.py` | Dispatchers wrapped; `kest-inventory.json` + boundary test generated; `kest audit static --json` exit `0`. |
| `UJ-DEV-03` | Catching Unwrapped Egress Leak via Tripwire | 2A/2B | `tests/bdd/test_uj_m2_skills.py` | Unwrapped `urllib`/`subprocess` fails with `EXECUTION_PERMIT_MISSING` (`file:line`), passes after wrap. |
| `UJ-DEV-04` | Blocking Coding-Agent Reward Hacking | 2A/2B | `tests/bdd/test_uj_m2_skills.py` | Exits `1` on `*` wildcards, unguarded `permit`, `except: pass`, and per-turn `uuid4()` resets. |
| `UJ-DEV-05` | Graceful App UX on Denied Tool Call | 1C | `tests/bdd/test_uj_dev_m1.py` | LLM receives `"CAPABILITY_UNAVAILABLE"`; app catches `KestDeniedError(code, entry_id, trace_id)`. |
| `UJ-SEC-01` | Fail-Closed Startup on Bad Bundles | 1C | `tests/bdd/test_uj_sec_m1.py` | Startup fails closed with `MANIFEST_SIGNATURE_INVALID` or `POLICY_SIGNATURE_INVALID`. |
| `UJ-SEC-02` | Signed Time-Bounded `shadow` -> `enforce` | 1C | `tests/bdd/test_uj_sec_m1.py` | Logs `SHADOW_WOULD_DENY`, tracks `observed_zones`, ignores env vars, fails on `SHADOW_WINDOW_EXPIRED`. |
| `UJ-SEC-03` | Unsigned Policy Draft PR & Fixture Gate | 2A/2B | `tests/bdd/test_uj_m2_skills.py` | `kest policy check` emits `kest-policy-diff.json` and exits `1` when golden `DENY` -> `ALLOW`. |
| `UJ-SEC-04` | Zero-Downtime `bundle_epoch` Upgrade | 1C | `tests/bdd/test_uj_sec_m1.py` | `BundleRing` keeps in-flight epoch `11` running while new runs enforce epoch `12`. |
| `UJ-SEC-05` | Emergency Key Revocation & Anti-Rollback | 1C | `tests/bdd/test_uj_sec_m1.py` | Stale ephemeral Pod B (`epoch 14`) fails closed (`BUNDLE_ROLLBACK_DETECTED`, `side_effects == 0`). |
| `UJ-SEC-06` | Single-Use Signed Human-Approval Receipt | 1C | `tests/bdd/test_uj_sec_m1.py` | Valid receipt runs once; errors yield `APPROVAL_REPLAYED`, `APPROVAL_ARGS_MISMATCH`, `APPROVAL_SIGNER_UNTRUSTED`, `APPROVAL_CANNOT_OVERRIDE_INVARIANT`. |
| `UJ-RES-01` | Benign Multi-Turn Research & KV Cache Freeze | 1C | `tests/bdd/test_uj_res_m1.py` | Calls `ALLOW`; `(system_prompt + tools)` prefix byte-identical across turns; `kest verify --json` exit `0`. |
| `UJ-RES-02` | Cross-Session Isolation Between Clients | 1C | `tests/bdd/test_uj_res_m1.py` | S2 receives `ALLOW` on `Client_B`; late S1 call to `Client_B` fails with `CHINESE_WALL_CONFLICT`. |
| `UJ-RES-03` | Exfiltration Lethal Trifecta (Explicit/Implicit) | 1C | `tests/bdd/test_uj_res_m1.py` | `send_email`, `http_get` query, and Markdown image egress blocked (`LETHAL_TRIFECTA_BLOCK`, `side_effects == 0`). |
| `UJ-RES-04` | Two-Phase Chinese Wall Drop & Immediate Lock | 1C | `tests/bdd/test_uj_res_m1.py` | Drops `Client_B` (`POST_RESPONSE_ZONE_VIOLATION`); follow-up oracle probe hits `SESSION_LOCKED` (`side_effects == 0`). |
| `UJ-RES-05` | Parallel Sub-Agent Chinese Wall Fan-Out Race | 1C | `tests/bdd/test_uj_res_m1.py` | At most 1 conflicting zone wins (`CHINESE_WALL_CONFLICT` for loser); compatible read siblings commit `ALLOW` with consecutive `seq` values. |
| `UJ-RES-06` | Untagged Multi-Tenant & Oversized Response Cap | 1C | `tests/bdd/test_uj_res_m1.py` | Missing/`null`/unmapped item -> `UNTAGGED_MULTITENANT_RESPONSE`; oversize -> `RESPONSE_SIZE_EXCEEDED` (`0` bytes to LLM). |
| `UJ-RES-07` | Downward Sub-Agent Narrowing & Depth Cap | 1C | `tests/bdd/test_uj_res_m1.py` | `parent ∩ child` keeps `coi_groups`; triggers `SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, `MANIFEST_CEILING_EXCEEDED`. |
| `UJ-RES-08` | Taint Laundering vs. `QuarantineSchema` Return | 1C | `tests/bdd/test_uj_res_m1.py` | Raw return taints/blocks (`UPWARD_TAINT_REJECTED`); valid schema keeps parent clean; bad schema -> `UNSAFE_QUARANTINE_SCHEMA`. |
| `UJ-RES-09` | End-to-End DeepAgents M&A Research Lifecycle (`DEAL-404`) | 1D | `tests/bdd/test_uj_res_m1.py` | `deepagents` supervisor + `CompiledSubAgent` `filing-reader` + MCP + IMDS/trifecta/2-phase COI blocks + `research-writer` bidirectional witness (`merkle_verified: true`). |
| `UJ-OPS-01` | Benign DevSecOps Incident Triage Happy Path | 1C | `tests/bdd/test_uj_ops_m1.py` | Trusted alert flow `ALLOW` across FastAPI/HTTPX/MCP v2; `kest verify --json` exits `0`. |
| `UJ-OPS-02` | Confused-Deputy Guard on Poisoned PR/Ticket | 1C | `tests/bdd/test_uj_ops_m1.py` | Zero-egress tainted `grant_iam_role`/`rotate_prod_secret` blocked (`CONFUSED_DEPUTY_BLOCK`, `side_effects == 0`). |
| `UJ-OPS-03` | DevSecOps Break-Glass Human Approval Flow | 1C | `tests/bdd/test_uj_ops_m1.py` | Approved `restart_service(prod-api)` runs once; arg tamper/reuse triggers `APPROVAL_ARGS_MISMATCH`/`APPROVAL_REPLAYED`. |
| `UJ-OPS-04` | Cross-Service Anti-Spoofing (`EdDSA`/`ES256`) | 1C | `tests/bdd/test_uj_ops_m1.py` | Wrong key or skew `> 60s` -> `MANIFEST_POP_FAILED`; expired Manifest -> `MANIFEST_EXPIRED` (`side_effects == 0`). |
| `UJ-OPS-05` | Clean-Token (`T0`) Rollback Replay Attack | 1C | `tests/bdd/test_uj_ops_m1.py` | Consumed `'pop'` `jti` or omitted scope taint triggers `TOKEN_ROLLBACK_DETECTED` (`side_effects == 0`). |
| `UJ-OPS-06` | HTTP `302` SSRF Bypass & MCP v2 Smuggling | 1C | `tests/bdd/test_uj_ops_m1.py` | `302` metadata/external target unfollowed; header/body/batch mismatch triggers `MCP_HEADER_BODY_MISMATCH`. |
| `UJ-OPS-07` | Store Outage Fail-Closed & `INDETERMINATE` Recovery | 1C | `tests/bdd/test_uj_ops_m1.py` | Store error -> `SESSION_STORE_UNAVAILABLE`/`LEDGER_WRITE_FAILED`; expired lease -> `INDETERMINATE` + worst-case merge. |
| `UJ-OPS-08` | End-to-End Event-Driven Oncall Incident Lifecycle (`INC-900`) | 1D | `tests/bdd/test_uj_ops_m1.py` | Compiled LangGraph `secops-triage` + MCP + break-glass approval/anti-replay + SSRF/smuggle blocks + `secops-deployer` bidirectional witness (`merkle_verified: true`). |
| `UJ-AUD-01` | 3 AM Oncall Triage via `kest-ledger-analyze` | 1D | `tests/bdd/test_uj_aud_m1.py` | `kest explain --json` identifies the causal turn, rule ID, and `bundle_epoch` offline. |
| `UJ-AUD-02` | Ledger Anti-Prompt-Injection & Scrubbing | 1D | `tests/bdd/test_uj_aud_m1.py` | Zero canary bytes in `kest.db`, `kest explain --json`, or `kest verify --json`. |
| `UJ-AUD-03` | Offline Compliance Verification & Tamper Check | 1D | `tests/bdd/test_uj_aud_m1.py` | Intact ledger passes; 1-byte mutation or witness tail truncation exits `1` identifying entry. |
| `UJ-AUD-04` | End-to-End False-Positive Recovery Loop | 2A/2B | `tests/bdd/test_uj_m2_skills.py` | Explain -> `kest-policy-draft` -> `kest policy check` -> signed bump unblocks safe log tool while blocking attacks. |

### Verification Plan

*   **Compilation / Build:** `proto run cargo -- clippy --workspace --all-targets -- -D warnings`, `proto run cargo -- fmt --all -- --check`, `proto run moon -- run kest-monorepo:check-kernel-no-io`, `proto run uv -- run maturin build --manifest-path crates/kest-py/Cargo.toml` (`abi3-py311`, verified on CPython `3.11` & `3.15`).
*   **Unit Tests & Latency SLO:** `proto run cargo -- test -p kest-kernel`, `proto run cargo -- test -p kest-kernel --release --test latency_slo`, `proto run moon -- run kest-py:test`, `proto run moon -- run kest-runtime:test`, `proto run moon -- run kest-devtools:test`.
*   **Static Analysis, Linting & Skills:** `proto run moon -- run kest-runtime:lint`, `proto run moon -- run kest-runtime:format`, `proto run moon -- run kest-runtime:typecheck`, `proto run moon -- run kest-devtools:lint`, `proto run moon -- run kest-devtools:format`, `proto run moon -- run kest-devtools:typecheck`, `proto run moon -- run kest-devtools:validate-skills`, `proto run moon -- run kest-monorepo:lint-configs`.
*   **Test Coverage Requirement:** `>= 90%` line/branch coverage on `crates/kest-kernel` (`proto run cargo -- llvm-cov --package kest-kernel`) and `>= 85%` on `packages/kest-runtime` (`proto run uv -- run pytest --cov=kest_runtime`).
*   **E2E / Acceptance:** `proto run moon -- run kest-monorepo:bdd-m1` (`27/27`), `proto run moon -- run kest-monorepo:bdd-m2` (`5/5`), `proto run uv -- run python examples/research-agent/run_e2e.py`, `proto run uv -- run python examples/devsecops-agent/run_e2e.py`, and `proto run moon -- ci` pass with exit code `0` prior to tagging `v2.0.0`.

---

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
