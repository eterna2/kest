# Kest v2 Security Assurance Case

This assurance case justifies why Kest `v2.x` meets its stated security
requirements. It documents the threat model, trust boundaries, secure design
principles applied, mitigations for common weaknesses, and automated
verification evidence.

For normative architectural contracts, see
[`docs/designs/kest-v2-architecture.md`](../designs/kest-v2-architecture.md),
[`docs/designs/sqlite-ledger-lifecycle.md`](../designs/sqlite-ledger-lifecycle.md), and
[`docs/designs/postgres-coalesced-store.md`](../designs/postgres-coalesced-store.md).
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
   into a signed SQLite WAL or PostgreSQL Merkle DAG verifiable offline or via
   read-only snapshot (`kest verify`) with zero raw payloads, prompts, or secrets
   recorded in ledger entries or OpenTelemetry spans/baggage.

---

## 2. Trust Boundaries

```mermaid
flowchart LR
    U["Untrusted Inputs<br/>(LLM outputs, external PRs, web/email, MCP peers)"]
    H["Host Python Runtime<br/>(kest-runtime adapters, Sqlite/PostgresCoalescedStore)"]
    K["Pure-Data Rust Kernel<br/>(crates/kest-kernel — zero I/O)"]
    S["TrustBundle Signers / KMS<br/>(manifest, policy, approval, ledger keys)"]
    L["Tamper-Evident Ledger<br/>(SQLite WAL or PostgreSQL Merkle DAG)"]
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
| **Runtime -> Audit Storage (SQLite)** | Offline verifier (`kest verify`) & `crates/kest-kernel` | Mutable local PVC, multi-process writers, disk exhaustion, post-hoc segment deletion | Exclusive `.kest.lock` advisory lock, `CHECK (>= 0)` bounds on fresh tables (and migrated `max_pruned_created_utc`), side-effect-free `check_readiness()`, explicit bounded `prune_expired()`, `JWS_TYP_SEGMENT_META` (`application/kest-segment-meta+jws`) verification against `TrustBundle.ledger_verifiers`, `verify_ledger_chain_with_options`, `prev_segment_sha256` chaining, two-stage disk cap with `drain_headroom_bytes`, bidirectional `--witness-ledger` cross-check |
| **Runtime -> Audit Storage (PostgreSQL)** | Read-only verifier (`kest_verifier_role` / JSONL snapshot) & `crates/kest-kernel` | Stateless multi-replica writers, PgBouncer transaction pooling, compromised runtime DB credentials, cross-tenant rows, clock skew, tail truncation | Zero runtime DDL (`kest db schema --backend postgres`), least-privilege `kest_runtime_role` (zero `UPDATE`/`DELETE`/`TRUNCATE` on `ledger_entries`), defense-in-depth append-only triggers (`BEFORE UPDATE OR DELETE`, `BEFORE TRUNCATE` per partition; `SECURITY INVOKER` with zero catalog lookups; note owners/superusers can still bypass via `DETACH PARTITION`, `DROP TABLE`, `DISABLE`/`DROP TRIGGER`, `CREATE OR REPLACE FUNCTION`, or `session_replication_role = 'replica'`), optional `ENABLE ROW LEVEL SECURITY` (`agent_id = current_user`) across 8 `agent_id`-keyed tables, injective length-prefixed `pg_advisory_xact_lock`, PostgreSQL `clock_timestamp()` anchoring + `MAX_FUTURE_CLOCK_SKEW_SECONDS = 300`, `scrub_store_error` DSN/credential redaction, `SKIP LOCKED` pruning + watermark sealing, `REPEATABLE READ READ ONLY` `kest verify` / `kest explain` with `completeness_scope` |
| **Runtime -> Archive / SIEM Sinks** | Kest worker threads & owned HTTP clients (`internal_io_scope()`) | Caller-supplied `ArchiveSink`, `LedgerLogSink`, injected HTTP clients / OTel `LogExporter`s | Zero-payload `LedgerLogRecord` export, path-traversal-safe archive names, scrubbed `tailer_last_error`, `follow_redirects=False`, HTTPS required on non-loopback endpoints; untrusted caller coroutines and injected clients execute outside `internal_io_scope()` so runtime tripwires remain active |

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
| **Audit log deletion, whole-segment removal, or cross-store swap** | Compromised host edits historical SQLite rows, deletes a completed sealed segment, or swaps segments across stores | Hash-chained JWS Merkle DAG + `JWS_TYP_SEGMENT_META` (`application/kest-segment-meta+jws`) verified inside `crates/kest-kernel` (`verify_segment_meta` against `TrustBundle.ledger_verifiers`) with `prev_segment_sha256` and `merkle_entries_digest` checks; `verify_ledger_chain_with_options` requires `seq == 0` unless `allow_archived_prefix` is enabled for a rotated stream starting at `generation > 1` (`kest verify` exits `1`) |
| **Multi-process SQLite split-brain** | Second replica or process opens the same rotated `<db_path>.segments/` directory concurrently | Exclusive OS advisory file lock `.kest.lock` (`fcntl.flock(LOCK_EX \| LOCK_NB)` on POSIX, never unlinked on close; byte-0 `msvcrt.locking` on Windows) fails closed (`SESSION_STORE_UNAVAILABLE`) |
| **Disk exhaustion & archival stall deadlock** | Archival target stalls until local PVC approaches capacity while two-phase calls remain in flight | Two-stage disk cap (`soft_max_disk_bytes`, `max_disk_bytes`, plus `shutil.disk_usage().free < drain_headroom_bytes`) blocks new calls (`LEDGER_WRITE_FAILED`) while draining `commit_post_response`, `ResultReturn`, and `INDETERMINATE` expired-lease recovery within reserved `drain_headroom_bytes`; zero unarchived segments are deleted |
| **Expired-session taint resurrection & watermark/tombstone poisoning** | Attacker reuses a pruned tainted `session_id`, sends future-dated `sess-<ts>-<hex>` IDs, or floods unauthenticated `HandoffIn` denials | Time-encoded `new_session()` IDs (`sess-<10-digit unix_sec>-<32 hex>`) with `MAX_FUTURE_CLOCK_SKEW_SECONDS = 300`, monotonic `max_pruned_created_utc` updated strictly from expired authenticated `session_state` rows, and tiered `session_tombstones` (`2 * session_ttl_seconds` for generated IDs, `custom_tombstone_ttl_seconds` for custom IDs, capped at `max_tombstone_rows = 100_000`) that never tombstone unauthenticated `unpersisted_handoff_heads` (capped at `max_unpersisted_handoff_heads = 10_000`); fails closed with `SESSION_LOCKED` |
| **Archive path traversal & SIEM secret leakage** | Adversarial `agent_id`/`store_id` attempts `../` archive object keys, or SIEM transport errors leak tokens or raw payloads | Path-traversal-safe archive names (`[^A-Za-z0-9._-]` sanitization rejecting/normalizing `.`, `..`, and `..` sequences), zero-payload `LedgerLogRecord` tailing, credential-scrubbed `tailer_last_error`, `OtlpHttpJsonLogSink` HTTPS enforcement (`allow_insecure_http=False` for non-loopback), `follow_redirects=False`, 1 MiB response cap, and strict `internal_io_scope()` separation |
| **PostgreSQL credential leakage, DDL escalation & row mutation** | Compromised stateless replica attempts `DELETE`/`UPDATE`/`TRUNCATE` on `ledger_entries`, reads another agent's rows, alters schema, or leaks DSN credentials in exception messages | Provisioned offline via `kest db schema --backend postgres`; `kest_runtime_role` has append-only privileges on `ledger_entries` and zero DDL rights; append-only triggers (`BEFORE UPDATE OR DELETE`, plus `BEFORE TRUNCATE` on the parent and each child partition, `SECURITY INVOKER` with zero catalog lookups) block accidental/single-role mutation while leaving external immutable shipping mandatory against owner/superuser bypasses; optional `ENABLE ROW LEVEL SECURITY` template restricts all 8 `agent_id`-keyed tables to `agent_id = current_user`; `scrub_store_error` strips DSNs, URIs, and credentials before raising/logging; TTLs/leases/JTIs anchor to PostgreSQL `clock_timestamp()` |
| **PostgreSQL multi-replica races & silent tail truncation** | Concurrent replicas race `seq = 0`, replay `approval_jti`/`pop_jti`, execute stale reclaimed leases, or truncate trailing entries | Injective length-prefixed `pg_advisory_xact_lock`, `PRIMARY KEY (agent_id, kind, jti)` on `consumed_jtis` (plus non-unique `(agent_id, session_id, seq)` index on partition-ready `ledger_entries`), atomic `DELETE FROM inflight_intents ... RETURNING entry_id` reclaimed-lease fencing, `FOR UPDATE SKIP LOCKED` pruning with monotonic `max_pruned_created_utc` watermark sealing, and read-only `REPEATABLE READ` `kest verify` / `kest explain` (live `--pg-dsn-env` or offline `--jsonl`) with cross-mode bidirectional witness verification and explicit `completeness_scope` |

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
| **CWE-22 (Path Traversal)** | Archive object keys sanitize `agent_id` and `store_id` via `[^A-Za-z0-9._-]`, normalize/reject `.`, `..`, and `..` sequences, and `RotationConfig.store_id` plus `verify_segment_meta` enforce `^[A-Za-z0-9._-]{1,64}$` (rejecting `.`, `..`, and trailing `.`). |
| **CWE-287 / CWE-347 (Improper Auth / Signature Verification)** | `EdDSA` / `ES256` allowlist, explicit JWS `typ` checks (including `JWS_TYP_SEGMENT_META` = `application/kest-segment-meta+jws` verified against `TrustBundle.ledger_verifiers`), RFC 8785 JCS canonicalization, `kid`/issuer/`not_after`/skew enforcement (`crates/kest-kernel/src/{crypto,ledger}.rs`). |
| **CWE-294 (Authentication Bypass by Replay)** | Single-use `consumed_pop_jtis` / `consumed_approval_jtis`, monotonic `bundle_epoch` / `revocation_epoch` watermarks, and O(1) expired-session sealing via `MAX_FUTURE_CLOCK_SKEW_SECONDS = 300`, `max_pruned_created_utc` (authenticated `session_state` only), and tiered `session_tombstones` (`packages/kest-runtime/src/kest_runtime/stores/`). |
| **CWE-400 (Uncontrolled Resource Consumption)** | Whole-DB Generation Rotation with two-stage disk cap (`soft_max_disk_bytes`, `max_disk_bytes`, `drain_headroom_bytes`), bounded `unpersisted_handoff_heads` (`10_000`) and `session_tombstones` (`100_000`), and `1 MiB` response body cap in `OtlpHttpJsonLogSink`. |
| **CWE-636 (Not Failing Securely)** | Fail-closed `KestDeniedError` on all invalid/unavailable states (`.kest.lock` contention, `PRAGMA quick_check(1)` failure, `max_disk_bytes` saturation, expired sessions); production `assert` checks replaced with explicit `RuntimeError` so `python -O` cannot strip guards. |
| **CWE-863 (Incorrect Authorization)** | Stage 1B invariants evaluated independently of Cedar policies + `kest policy check` regression gates. |
| **CWE-918 (SSRF)** | `KestAsyncTransport` disables redirects and pins validated non-private IPs. `OtlpHttpJsonLogSink` disables redirects (`follow_redirects=False`) and rejects non-loopback cleartext `http://` endpoints unless `allow_insecure_http=True`. |
| **CWE-1333 (ReDoS)** | `quarantine.rs` enforces anchored `^...$`, no top-level `\|` alternation, 64-char pattern cap, and uses Rust's linear-time `regex` crate. |
| **CWE-532 (Insertion of Sensitive Info into Logs)** | Payload-free `ledger_entries`, `segment_meta`, `LedgerLogRecord` SIEM batches, and OTel spans (`KestTelemetry`); `tailer_last_error` and `scrub_store_error` scrub DSNs, URL userinfo, query strings, bearer tokens, and auth headers; denials return opaque `"CAPABILITY_UNAVAILABLE"` (`llm_message`) to models. |
| **OWASP LLM01 / LLM06 / Agentic Risks (Prompt Injection, Excessive Agency)** | Lethal Trifecta, Confused Deputy, Chinese Wall, Manifest Ceilings, subagent authority attenuation, and quarantined structured returns. |

---

## 6. Verification & Assurance Evidence

Every pull request and release continuously verifies the claims above:

- **Acceptance & Unit Testing:** `38` Outside-In BDD scenarios (`tests/bdd/`: `32` offline covering `UJ-DEV`, `UJ-SEC`, `UJ-RES`, `UJ-OPS`, `UJ-AUD`, and `UJ-M2`, plus `6` live PostgreSQL scenarios `UJ-PG-01`..`UJ-PG-06`); `>= 90%` line coverage gate on `crates/kest-kernel`; `>= 85%` line coverage gate on `packages/kest-runtime`; `9` runnable offline end-to-end examples.
- **Fuzzing & Property Testing:** Standalone `cargo-fuzz` harness ([`crates/kest-kernel/fuzz/`](../../crates/kest-kernel/fuzz/)) covering JCS canonicalization, manifest verification, and quarantine schema compilation; Python Hypothesis FFI fuzzing (`crates/kest-py/tests/test_ffi_fuzz_and_memory.py`).
- **Static Analysis (SAST):** Semgrep (OWASP, Python, Rust, TypeScript, secrets, GitHub Actions, plus custom repo invariants in `.semgrep/kest-security.yml`), GitHub CodeQL (`python`, `rust`, `javascript-typescript`, `actions`), Ruff `S` (`flake8-bandit`), `mypy --strict`, and `cargo clippy --all-targets -- -D warnings`.
- **Architecture Enforcement:** `kest-monorepo:check-kernel-no-io` verifies zero forbidden I/O dependencies or syscalls in `crates/kest-kernel`.
- **Supply Chain & Release Integrity:** Google OSV-Scanner (`.osv-scanner.toml`), `cargo-audit`, `cargo-deny` (`deny.toml`), `pip-audit`, `bun audit`, Gitleaks secret scanning, `actionlint`, `zizmor`, full 40-char SHA action pinning, OpenSSF Scorecard, Syft CycloneDX SBOMs (`sbom-*.cdx.json`), Sigstore/SLSA build provenance (`*.intoto.jsonl`), and GitHub Immutable Releases.

### Residual Risks & Known Limitations

- **Single-Maintainer Bus Factor:** Currently maintained by `@eterna2`; tracked in [`GOVERNANCE.md`](../../GOVERNANCE.md) and [`ROADMAP.md`](../../ROADMAP.md).
- **Host Process Compromise:** Because Kest runs in-process inside the Python application, a compromised host interpreter with root/memory access or leaked signing keys lies outside Kest's runtime boundary. Production deployments should store signing keys in HSM/KMS and keep private keys out of runtime processes.
- **Upstream Unmaintained Advisory (`RUSTSEC-2026-0543`):** Transitive optional `chrono 0.4.46` entry in `Cargo.lock` via `serde_with` / `cedar-policy` is uncompiled (`cargo tree --target all --all-features -i chrono` is empty) and tracked in [#133](https://github.com/eterna2/kest/issues/133).
