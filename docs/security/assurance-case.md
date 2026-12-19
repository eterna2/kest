# Kest v2 Security Assurance Case

This assurance case justifies why Kest `v2.x` meets its stated security
requirements. It documents the threat model, trust boundaries, secure design
principles applied, mitigations for common weaknesses, and automated
verification evidence.

For normative architectural contracts, see
[`docs/designs/kest-v2-architecture.md`](../designs/kest-v2-architecture.md).
For vulnerability reporting and release verification, see
[`SECURITY.md`](../../SECURITY.md).

---

## 1. Security Objectives & Claims

Kest's core top-level claim is:

> **Claim:** An AI agent wrapped with Kest v2 cannot execute an unapproved,
> invariant-violating, or unlogged tool call, HTTP egress request, MCP call, or
> subagent handoff — even under adversarial prompt injection, misconfigured
> customer Cedar policies, or compromised child subagents — and every decision
> is provably auditable offline.

This decomposes into five enforceable sub-claims:

1. **Fail-Closed Default:** Any missing manifest, invalid/expired signature,
   revoked key, malformed policy, epoch rollback, or unavailable state/ledger
   store halts execution via `KestDeniedError`.
2. **Non-Bypassable Stage 1B Invariants:** Session Lock, Manifest Ceilings,
   Chinese Wall (COI mutual exclusion), Confused Deputy, Lethal Trifecta, and
   Upward Taint / Schema Quarantine cannot be overridden by customer Cedar
   policies or human approval tokens (only `CONFUSED_DEPUTY_BLOCK` accepts a
   single-use signed approval).
3. **Pure-Data Kernel Isolation:** All cryptographic verification, canonical
   serialization, invariant checks, Cedar policy evaluation, and Merkle proof
   verification run in `crates/kest-kernel` with zero filesystem, network,
   environment, or subprocess syscalls.
4. **Role-Separated Cryptography:** Disjoint `TrustBundle` signer roles
   (`manifest_signers`, `policy_signers`, `approval_signers`,
   `ledger_verifiers`) with explicit JWS `typ` headers, algorithm allowlist
   (`EdDSA`, `ES256`), and RFC 8785 JCS canonicalization prevent cross-role
   key confusion and signature malleability.
5. **Tamper-Evident, Payload-Free Lineage:** Every decision is hash-chained
   into a signed SQLite WAL Merkle DAG verifiable offline (`kest verify`) with
   zero raw payloads, prompts, or secrets recorded in ledger entries or
   OpenTelemetry spans/baggage.

---

## 2. Trust Boundaries

```mermaid
flowchart LR
    U["Untrusted Inputs<br/>(LLM outputs, external PRs, web/email, MCP peers)"]
    H["Host Python Runtime<br/>(kest-runtime adapters, SqliteCoalescedStore)"]
    K["Pure-Data Rust Kernel<br/>(crates/kest-kernel — zero I/O)"]
    S["TrustBundle Signers / KMS<br/>(manifest, policy, approval, ledger keys)"]
    L["Tamper-Evident Ledger<br/>(SQLite WAL Merkle DAG, kest.db)"]
    T["Downstream Side Effects<br/>(Tools, HTTPX egress, FastAPI, MCP v2)"]

    U -->|"untrusted args / responses"| H
    S -.->|"EdDSA / ES256 JWS"| H
    H -->|"canonical JSON + snapshot"| K
    K -->|"Allow / ShadowAllow / Deny + KernelEffect"| H
    H -->|"atomic JWS-signed commit"| L
    H -->|"only with active ExecutionPermit"| T
```

| Boundary | Trusted Side | Untrusted / Constrained Side | Control Mechanism |
| :--- | :--- | :--- | :--- |
| **External Input -> Runtime** | `kest-runtime` | Prompts, web/email bodies, external PRs, MCP tool responses | Pre-call & post-response inspection (`permit.inspect_response`), response size caps, untrusted taint propagation |
| **Runtime -> Kernel (PyO3)** | `crates/kest-kernel` | Python caller & inputs | Pure-data Rust structs, strict serde deserialization, RFC 8785 JCS canonicalization, zero I/O / zero FFI callbacks |
| **Signer -> Runtime** | Disjoint `TrustBundle` public keys | JWS envelopes (`manifest`, `policy`, `approval`) | Explicit `typ` check, `alg` allowlist (`EdDSA`/`ES256`), `kid` lookup, `exp`/`±60s` clock skew, anti-rollback epochs |
| **Parent -> Child Subagent** | Parent `EffectiveLimits` | Delegated subagent / tool outputs | Monotonic permission/zone/depth attenuation (`handoff_out`/`handoff_in`), strict `QuarantineSchema` validation (`result_return`) |
| **Runtime -> Outbound Network** | Validated non-private destination | DNS rebinding, HTTP redirects, private/metadata IPs | `KestAsyncTransport` disables redirects (`follow_redirects=False`) and pins validated non-private IPs |
| **Runtime -> MCP v2 Peer** | Canonical request body | Spoofed `Mcp-Method` / `Mcp-Name` headers, JSON-RPC batches | Exact header/body matching (`MCP_HEADER_BODY_MISMATCH`), batch rejection, `request_sha256` PoP binding |
| **Runtime -> Audit Storage** | Offline verifier (`kest verify`) | Mutable disk / post-hoc log tampering | Parent hash-chaining, JWS-signed ledger entries, bidirectional `--witness-ledger` cross-check |

---

## 3. Threat Model

| Threat / Attack Scenario | Adversary Capability | Enforced Control & Denial Code |
| :--- | :--- | :--- |
| **Lethal Trifecta exfiltration** | Indirect prompt injection reads untrusted data + sensitive data, then attempts outbound egress | Unconditional Stage 1B invariant blocks egress (`LETHAL_TRIFECTA_BLOCK`) |
| **Confused Deputy privilege escalation** | Poisoned ticket/PR induces agent to call privileged mutations (e.g., `grant_iam_role`, `merge_pr`) | Manifest ceilings + Stage 1B invariant (`CONFUSED_DEPUTY_BLOCK`, `MANIFEST_CEILING_EXCEEDED`); only single-use signed approval scoped to exact args can override `CONFUSED_DEPUTY_BLOCK` |
| **Cross-tenant data contamination (Chinese Wall)** | Agent serving `Client_A` touches or leaks `Client_B` records across parallel branches or turns | COI group locks + two-phase response zone checks (`CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`, `UNTAGGED_MULTITENANT_RESPONSE`); `Lineage.merge` locks conflicting parallel `Send()` branches |
| **Subagent privilege laundering & upward taint** | Child agent exceeds parent charter, recurses unboundedly, or returns free-form prompt injections | Monotonic attenuation (`SUBAGENT_UNCHARTED`, `MAX_DEPTH_EXCEEDED`) + bounded `QuarantineSchema` validation (`UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`) |
| **Manifest, policy, or approval forgery / replay** | Attacker swaps stale bundle, replays approval token, or reuses key across roles | Role-separated `TrustBundle` keys, `bundle_epoch`/`revocation_epoch` watermarks, single-use `jti` tracking (`MANIFEST_SIGNATURE_INVALID`, `POLICY_SIGNATURE_INVALID`, `BUNDLE_ROLLBACK_DETECTED`, `APPROVAL_REPLAYED`, `APPROVAL_ARGS_MISMATCH`, `APPROVAL_SIGNER_UNTRUSTED`) |
| **Human-approval bypass of invariants** | Misconfigured workflow tries to approve Lethal Trifecta or Chinese Wall via signed token | Hard kernel refusal (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| **SSRF / DNS rebinding via agent HTTP calls** | Agent URL targets loopback, RFC 1918, link-local, or redirects to internal metadata endpoint | `KestAsyncTransport` blocks private IPs, disables redirects, and pins resolved IPs |
| **MCP header/body smuggling** | Attacker passes safe `Mcp-Name` header with privileged JSON-RPC body | `compute_mcp_request_sha256` + strict header/body parity check (`MCP_HEADER_BODY_MISMATCH`) |
| **Unclassified / shadow tool execution** | Developer or agent invokes tool omitted from signed `AgentManifest` | Default-deny (`TOOL_UNCLASSIFIED`, `CEDAR_DEFAULT_DENY`) + `kest audit static` CI gate |
| **Audit log deletion or silent rewrite** | Compromised host edits historical SQLite rows | Hash-chained JWS Merkle DAG breaks verification (`kest verify` non-zero exit) |

---

## 4. Secure Design Principles Applied

- **Fail-Safe Defaults:** Default-deny authorization (`CedarDefaultDeny`), closed 30-code `DenialCode` taxonomy, mandatory `shadow_expires_at` expiry (`ShadowWindowExpired`).
- **Least Privilege & Complete Mediation:** Explicit tool/zone/egress/mutation allowlists in signed `AgentManifest` (no wildcards `*`); every tool call runs through `KestRuntime.guard` and `ExecutionPermit` context isolation (`contextvars.copy_context()`).
- **Economy of Mechanism:** Small, auditable, zero-I/O Rust kernel (`crates/kest-kernel`) separated cleanly from Python I/O adapters.
- **Separation of Privilege:** Disjoint cryptographic keys per trust role (`manifest_signers`, `policy_signers`, `approval_signers`, `ledger_verifiers`); human approval cannot bypass non-overridable invariants.
- **Defense in Depth:** Stage 1A (crypto/protocol) -> Stage 1B (non-bypassable invariants) -> Stage 2 (Cedar 4.15 policy) -> post-response inspection -> tamper-evident ledger -> offline/CI static & runtime audits.
- **Least Common Mechanism / No Shared Ambient Authority:** Per-branch `copy_context()` permits in `KestToolNode` prevent concurrent `Send()` branches from sharing or clobbering active permits.

---

## 5. Common Weakness & OWASP Agentic Mitigations

| Weakness / Risk Class | Mitigation in Kest v2 |
| :--- | :--- |
| **CWE-20 (Improper Input Validation)** | Strict Draft 2020-12 `schemas/manifest.v2.schema.json`, strict Rust serde types, bounded `QuarantineSchema` (`crates/kest-kernel/src/quarantine.rs`), response byte limits (`ResponseSizeExceeded`). |
| **CWE-287 / CWE-347 (Improper Auth / Signature Verification)** | `EdDSA` / `ES256` allowlist, explicit JWS `typ` checks, RFC 8785 JCS canonicalization, `kid`/expiry/skew enforcement (`crates/kest-kernel/src/crypto.rs`). |
| **CWE-294 (Authentication Bypass by Replay)** | Single-use `consumed_pop_jtis` / `consumed_approval_jtis` and monotonic `bundle_epoch` / `revocation_epoch` watermarks (`packages/kest-runtime/src/kest_runtime/stores/`). |
| **CWE-636 (Not Failing Securely)** | Fail-closed `KestDeniedError` on all invalid/unavailable states; production `assert` checks replaced with explicit `RuntimeError` so `python -O` cannot strip guards. |
| **CWE-863 (Incorrect Authorization)** | Stage 1B invariants evaluated independently of Cedar policies + `kest policy check` regression gates. |
| **CWE-918 (SSRF)** | `KestAsyncTransport` disables redirects and pins validated non-private IPs. |
| **CWE-1333 (ReDoS)** | `quarantine.rs` enforces anchored `^...$`, no top-level `\|` alternation, 64-char pattern cap, and uses Rust's linear-time `regex` crate. |
| **CWE-532 (Insertion of Sensitive Info into Logs)** | Payload-free `ledger_entries` and OTel spans (`KestTelemetry`); denials return opaque `"CAPABILITY_UNAVAILABLE"` (`llm_message`) to models. |
| **OWASP LLM01 / LLM06 / Agentic Risks (Prompt Injection, Excessive Agency)** | Lethal Trifecta, Confused Deputy, Chinese Wall, Manifest Ceilings, subagent authority attenuation, and quarantined structured returns. |

---

## 6. Verification & Assurance Evidence

Every pull request and release continuously verifies the claims above:

- **Acceptance & Unit Testing:** `32` Outside-In BDD scenarios (`tests/bdd/`) covering `UJ-DEV`, `UJ-SEC`, `UJ-RES`, `UJ-OPS`, `UJ-AUD`, and `UJ-M2`; `>= 90%` line coverage gate on `crates/kest-kernel`; `>= 85%` line coverage gate on `packages/kest-runtime`; `8` runnable offline end-to-end examples.
- **Fuzzing & Property Testing:** Standalone `cargo-fuzz` harness ([`crates/kest-kernel/fuzz/`](../../crates/kest-kernel/fuzz/)) covering JCS canonicalization, manifest verification, and quarantine schema compilation; Python Hypothesis FFI fuzzing (`crates/kest-py/tests/test_ffi_fuzz_and_memory.py`).
- **Static Analysis (SAST):** Semgrep (OWASP, Python, Rust, TypeScript, secrets, GitHub Actions, plus custom repo invariants in `.semgrep/kest-security.yml`), GitHub CodeQL (`python`, `rust`, `javascript-typescript`, `actions`), Ruff `S` (`flake8-bandit`), `mypy --strict`, and `cargo clippy --all-targets -- -D warnings`.
- **Architecture Enforcement:** `kest-monorepo:check-kernel-no-io` verifies zero forbidden I/O dependencies or syscalls in `crates/kest-kernel`.
- **Supply Chain & Release Integrity:** Google OSV-Scanner (`.osv-scanner.toml`), `cargo-audit`, `cargo-deny` (`deny.toml`), `pip-audit`, `bun audit`, Gitleaks secret scanning, `actionlint`, `zizmor`, full 40-char SHA action pinning, OpenSSF Scorecard, Syft CycloneDX SBOMs (`sbom-*.cdx.json`), Sigstore/SLSA build provenance (`*.intoto.jsonl`), and GitHub Immutable Releases.

### Residual Risks & Known Limitations

- **Single-Maintainer Bus Factor:** Currently maintained by `@eterna2`; tracked in [`GOVERNANCE.md`](../../GOVERNANCE.md) and [`ROADMAP.md`](../../ROADMAP.md).
- **Host Process Compromise:** Because Kest runs in-process inside the Python application, a compromised host interpreter with root/memory access or leaked signing keys lies outside Kest's runtime boundary. Production deployments should store signing keys in HSM/KMS and keep private keys out of runtime processes.
- **Upstream Unmaintained Advisory (`RUSTSEC-2026-0543`):** Transitive optional `chrono 0.4.46` entry in `Cargo.lock` via `serde_with` / `cedar-policy` is uncompiled (`cargo tree --target all --all-features -i chrono` is empty) and tracked in [#133](https://github.com/eterna2/kest/issues/133).
