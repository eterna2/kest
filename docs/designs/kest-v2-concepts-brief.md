# Kest v2 Redesign & Agent-Harness Governance (Superseded Stage-0 RFC Copy)

> **SUPERSEDED — HISTORICAL ONLY:** This Stage-0 local-CLI RFC (`kest init`, `kest hook`, `kest mcp-proxy`, rotated `JSONL` ledgers, `Kest-Cap`) is retired and superseded by [`concepts_brief.md`](../../concepts_brief.md) and the normative implementation baseline [`docs/designs/kest-v2-architecture.md`](./kest-v2-architecture.md). Do not implement commands or wire formats from this file.

---

* **Author:** Eterna2
* **Date:** 2026-12-16
* **Status:** Superseded RFC Brief (Historical Stage-0 Proposal)

## Overview

Kest v2 replaces the monolithic v0.3/v0.4 Python package (`kest-core`) with a modular, fail-secure security and provenance toolkit for coding agents and AI agent pipelines. In v0.3/v0.4, bolting policy engines, data vaults, sandboxes, and FastAPI plugins into one Python namespace produced unenforced enterprise policy tiers, policy cache collisions, unsigned identity claims in W3C Baggage, a 4 KB header scaling cliff, and a 94% multi-threaded Rust-Python FFI bottleneck.

The working hypothesis for Kest v2 pairs a compiled Rust cryptographic core (`kest-kernel`), a daemonless local CLI (`kest mcp-proxy` and `kest hook`) for Google Antigravity and Claude Code, and a scoped Python runtime (`kest-runtime` with `FastAPI`/`HTTPX` and `LangGraph`). Instead of stuffing growing JWS arrays into W3C Baggage, Kest v2 keeps wire headers constant in size (`Kest-Lineage <= 640 B` and `Kest-Cap <= 4,096 B`) while appending full Merkle DAG records to an on-disk ledger and enforcing Cedar policies without requiring Kubernetes or SPIRE on day one.

## Analysis

Seven independent Goldfish reviewers (`egm-design`, `egm-zoom-out`, `egm-inventive-catalyst`, `egm-implementation-readiness`, `egm-comprehension`, `egm-structural`, and `egm-codebase-details`) challenged [`KEST-V2-REQUIREMENTS.md`](../redesign/KEST-V2-REQUIREMENTS.md). Their consensus critique is clear: **while the security fixes over v0.3/v0.4 are sound, the proposed `v2.0 MVP` still bundles two separate products and over-engineers local state coordination.**

1. **Two Products Fused into One MVP (`egm-zoom-out`, `egm-implementation-readiness`):** Local coding-agent CLI workflows (`kest init`, `kest hook`, `kest mcp-proxy`) and distributed Python microservice workflows (`kest-runtime`, `FastAPI`/`LangGraph`, OIDC/JWKS, `Kest-Lineage`/`Kest-Cap` wire envelopes) serve distinct users and double initial complexity.
2. **Dual-PEP Split-Brain & Hand-Rolled Filesystem IPC (`egm-zoom-out`, `egm-design`, `egm-inventive-catalyst`, `egm-implementation-readiness`, `egm-structural`):** Governing MCP calls in both `kest hook` and `kest mcp-proxy` forced four `.kest/state/` lock/FIFO/WAL protocols, cross-session `{}` key collisions, multi-tab `resources/read` lockouts, and multiple `fsync` + `rename` calls that break `p99 <= 5 ms` cold-hook targets.
3. **Wire Budget Crunch & Hop-3 Bottleneck (`egm-design`, `egm-inventive-catalyst`, `egm-structural`, `egm-zoom-out`):** JWS-arrays-in-JSON consume `~3.3–3.7 KB`, force Hop-3 `PolicyAuthoritySigner` round-trips, fail on multi-link re-tainting (`4 * 16` tuples), and break cross-process `Lineage.merge()` when `JSONL` stores are local-only.
4. **Onboarding & UX Dead-Ends (`egm-comprehension`, `egm-design`, `egm-implementation-readiness`, `egm-zoom-out`):** Default blocking of `npx -y`/`uvx`, missing `kest init --dry-run`/`--revert`, out-of-band `kest approve <challenge_id>` vs `opaque_agent_reason`, and absence of a 60-second plain-English overview + glossary hurt `< 5 min` adoption.
5. **MCP Proxy & Storage Gaps (`egm-design`, `egm-inventive-catalyst`, `egm-implementation-readiness`):** Missing `env_clear()` on `--upstream-stdio`, missing `prompts/get` + `tools/list` pinning, `256 B` SSE overlap missing multi-line PEM secrets, lock-free `JSONL` torn-line risk above 4 KB, and benign `Ctrl+C` crashes poisoning `kest verify`.
6. **Codebase Continuity (`egm-codebase-details`):** Confirmed `SEC-01..SEC-07` against `archived/v0.3/` and identified five proven assets/lessons to carry forward (`ORIGIN_TRUST_MAP`, `serde_json_canonicalizer`, `contextvars.copy_context()` + bounded executor `A-01`, eager middleware init `T-04`, frozen `#[pyclass]` `T-06`).

## Goals vs. Non-Goals

* **In-Scope Goals:** Fix `SEC-01..SEC-07`, establish modular `kest-kernel` / CLI / `kest-runtime` boundaries, enforce MCP JSON-RPC + stdio environment isolation, provide reversible `< 5 min` onboarding (`--dry-run`, `--revert`, `doctor`), and persist tamper-evident rotated audit ledgers.
* **Out-of-Scope Non-Goals (`v2.1+` / `v2.2`):** OPA/Rego parity, premature `PolicyCache`, `HandleVault`/`TemplateEngine`, multi-cloud `kest-sandbox`, Envoy `kest-gateway`, A2A mesh, SPIFFE/SPIRE, Rekor/RFC 3161 anchoring, and claiming Stage 0 same-UID hooks contain adversarial shell scripts.

## Alternatives Weighed

1. **Dual-PEP FIFOs vs. Single-Boundary Ownership + Embedded SQLite WAL** (`kest hook` for native tools only; `kest mcp-proxy` for MCP calls only).
2. **Custom JWS-Array `Kest-Cap` in `v2.0.0` vs. Deferring Multi-Hop Capabilities / Adopting `biscuit-auth` in `v2.1`**.
3. **YAML-to-Cedar Transpiler + `PolicyCache` vs. Direct `.cedar` Templates with Zero `PolicyCache`**.
4. **Out-of-Band `kest approve` vs. Native Harness `ask` Prompts for Stage 0 Local Developers**.
5. **Callback-Heavy Rust FFI (`v0.3`) vs. Unified Sans-IO State Machine in `kest-kernel`**.

## Key Decisions & Staging for Next Steps

* Isolate local state behind a `SessionStateBackend` trait; use explicit cancellation receipts (`cancelled_by_caller`/`timed_out`) on `SIGINT`/`notifications/cancelled`; lock + rotate `JSONL` ledgers.
* Harden `kest mcp-proxy` with `env_clear()`, `prompts/get` + `tools/list` schema pinning, `Policy::none()`, and prefix-triggered dynamic SSE holdback (`<= 4–8 KB`).
* Add `kest init --dry-run` / `--revert` / `kest doctor`, separate `kest-managed.cedar` vs `custom.cedar`, add a 60-second plain-English overview + Glossary, and carry forward proven `archived/v0.3` primitives.

## Open Trade-Offs for Human Review

1. **Release Sequencing:** Ship `v2.0.0` as standalone Rust CLI only (`kest init`, `kest hook`, `kest mcp-proxy`, `kest verify`) before `kest-runtime` (`v2.0.1`/`v2.1`), or ship both in `v2.0.0`?
2. **Boundary Ownership:** Adopt Single-Boundary Ownership (`kest hook` = native tools; `kest mcp-proxy` = MCP) + embedded `SQLite WAL` behind `SessionStateBackend`, deleting forward/return FIFOs?
3. **Capability Tokens & `v0.4` Shim:** Defer multi-hop `Kest-Cap` chaining to `v2.1` using `biscuit-auth` (removing `PolicyAuthoritySigner` from `v2.0.0`), and pull a read-only `v0.3/v0.4` `Passport` offline verification shim into `v2.0.0`?
4. **Policy Simplicity:** Ship curated `.cedar` starter templates (2 tiers: `org/managed` + `workspace`) with zero `PolicyCache` in `v2.0.0`?
5. **Local Developer UX:** Use native harness `ask`, `env://` (`op run`), and warn-only `npx -y`/`uvx` in `balanced` mode for Stage 0, reserving SHA-256 pinning and `kest approve --pending` JWS challenges for `strict`/enterprise/headless workflows?
