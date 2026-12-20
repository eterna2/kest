---
name: kest-v2-architecture
description: >-
  Use this skill when designing, reviewing, or implementing Kest v2 packages,
  wire formats, policy logic, or agent-harness integrations to ensure alignment
  with docs/designs/kest-v2-architecture.md and concepts_brief.md. Don't use for
  generic repo chores unrelated to Kest architecture.
metadata:
  internal: "true"
---

# Kest v2 Architecture & Design Guardrails

## Authoritative References

1. [`docs/designs/kest-v2-architecture.md`](../../../docs/designs/kest-v2-architecture.md) — Sole normative Kest v2 architecture, protocol contracts, and Outside-In TDD implementation plan (supersedes `concepts_brief.md` on package layout, CLI placement, and wheel targets).
2. [`docs/designs/kest-v2-user-journeys.md`](../../../docs/designs/kest-v2-user-journeys.md) — Enterprise behavior catalog with 5-surface assertions (`38` BDD scenarios in `tests/bdd/`: `32` offline + `6` live PostgreSQL).
3. [`concepts_brief.md`](../../../concepts_brief.md) — Historical brainstorm brief (superseded on package layout and wheel targets by `docs/designs/kest-v2-architecture.md`).
4. [`docs/research/agent-harness-integrations.md`](../../../docs/research/agent-harness-integrations.md) — Harness seams and protocol quirks.

## Core Invariants

- **Sans-IO Rust Kernel:** `crates/kest-kernel` executes JCS (RFC 8785), JWS (`EdDSA`/`ES256` + strict `typ`), pure-Rust Stage 1B invariants (`invariants.rs`), and Org Cedar `4.15.0` evaluation as pure data without Rust→host FFI callbacks or I/O crates.
- **Stateless PostgreSQL Store & Shared Engine (`v2.2` Spec 1):** `packages/kest-runtime` implements `PostgresCoalescedStore` (lazy optional `postgres` extra, zero runtime DDL, `SKIP LOCKED` pruning, `agent_id`-keyed tables) sharing pure helpers in `stores/_engine.py` and credential redaction in `stores/_scrub.py`; `packages/kest-devtools` provides `kest db schema --backend postgres` plus read-only PostgreSQL (`--pg-dsn-env`) and JSONL (`--jsonl`) `kest verify`/`explain` with cross-mode witnesses and `completeness_scope`.
- **Role-Separated `TrustBundle`:** Never mix `manifest_signers`, `policy_signers`, `approval_signers`, and `ledger_verifiers`.
- **No `v0.3` Regressions:** Never re-introduce global `configure()`, `kest.jwt` in OTel baggage, un-evaluated policy tiers, multiplicative `(a * b) // 100` trust decay, or silent parse fallbacks.
- **Verify Before Finalizing:** Cross-check schemas, denial codes, and `v2.0` vs `v2.1+` boundaries against `docs/designs/kest-v2-architecture.md` and `docs/designs/kest-v2-user-journeys.md`.
