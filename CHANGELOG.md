# Changelog

All notable changes to Kest are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-18

Complete clean-slate redesign and implementation of Kest as an embedded enterprise AI agent security kernel and verifiable execution lineage platform (replacing legacy `v0.3.x`, preserved at git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1)).

### Added

- **Pure-Rust Policy & Crypto Kernel (`crates/kest-kernel`)**
  - **Stage 1A** pure-Rust protocol & cryptographic verification (`EdDSA`/`ES256`, JCS canonicalization, expiry/skew, epoch anti-rollback, single-use approvals).
  - Non-bypassable **Stage 1B** security invariants: **Session Lock**, **Manifest Ceilings**, **Chinese Wall** (tenant/zone mutual exclusion), **Confused Deputy**, **Lethal Trifecta**, and **Upward Taint / Schema Quarantine** (`QuarantineSchema`).
  - Declarative **Stage 2** organization authorization policies backed by `cedar-policy` `4.15`.
  - **Signed `AgentManifest` & `TrustBundle` verification** supporting `EdDSA` (`Ed25519`) and `ES256` (`P-256`), `kid` lookup, key rotation grace windows, and revocation checks.
  - Subagent delegation authority attenuation ensuring spawned child agents strictly narrow parent permissions and zones.
  - Deterministic RFC 8785 JSON Canonicalization (`serde_json_canonicalizer`) and Merkle DAG hash-chain verification (`kest-kernel` release latency SLO + `>= 90%` test coverage).
- **PyO3 `abi3` Python Bindings (`crates/kest-py`)**
  - `kest-kernel` Python wheel targeting CPython `abi3-py311` (`>=3.11,<3.16`), releasing the GIL during Rust kernel evaluation and cryptographic operations.
- **Top-Level Meta-Package (`packages/kest`)**
  - Added the top-level `kest` distribution (`pip install kest` for production runtime, `pip install "kest[cli]"` / `"kest[all]"` with extras) re-exporting public `kest_runtime` symbols and PEP 561 type markers.
- **Python Runtime SDK & Framework Adapters (`packages/kest-runtime`)**
  - `KestRuntime` (`from_bundle`, `guard`, `handoff_out`, `handoff_in`, `result_return`, `reload_bundle`, `freeze_initial_tools`), `ExecutionPermit`, fail-closed `KestDeniedError`, tamper-evident SQLite WAL ledger (`SqliteCoalescedStore`), and session lineage tracking.
  - Native boundary adapters for **FastAPI**, **HTTPX**, **LangGraph**, and **MCP v2** (`kest_runtime.adapters.*`).
- **Developer CLI & Bundled Skills (`packages/kest-devtools`)**
  - `kest` CLI commands: `dev-keygen`, `manifest verify`, `policy check`, `verify`, `explain`, `audit static`, `audit runtime`, and `skills install`.
  - Three shippable customer skills bundled inside `kest-devtools` (`kest_devtools/_bundled_skills`): `kest-ledger-analyze`, `kest-policy-draft`, and `kest-app-integrate`.
- **End-to-End Examples & Outside-In BDD Suite**
  - Seven offline runnable examples under `examples/` (including flagship `examples/research-agent/` built with `deepagents` and `examples/devsecops-agent/` built with compiled LangGraph `StateGraph`).
  - 32 Outside-In BDD acceptance scenarios in `tests/bdd/` (`27` Milestone-1 + `5` Milestone-2) exercising every user journey (`UJ-DEV`, `UJ-SEC`, `UJ-RES`, `UJ-OPS`, `UJ-AUD`, `UJ-M2`).
- **Documentation Portal, Governance, & Hardened CI/CD**
  - Brand-new Astro + Starlight documentation portal (`website/` -> `https://kest.sh`) featuring full API references, detailed guides, synchronized light/dark editorial mode, and an Engineering Blog + RSS feed.
  - Hardened CI/CD & security pipeline (`.github/workflows/ci.yml`, `security.yml`, `scorecard.yml`, `deploy-site.yml`, `release*.yml`) featuring Semgrep SAST, CodeQL, `cargo-audit`, `cargo-deny`, `pip-audit`, `bun audit`, Gitleaks, `actionlint`, `zizmor`, OpenSSF Scorecard, Astro GitHub Pages deployment, per-package OIDC PyPI Trusted Publishing, and SLSA build provenance attestations.
