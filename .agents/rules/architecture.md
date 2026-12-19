---
trigger: model_decision
description: Kest v2 modular package boundaries, sans-IO pure-data Rust kernel invariant, and zero-global runtime rules.
---

# Kest v2 Architecture Rules

- **Package Separation:** Keep `crates/kest-kernel` (pure-data Rust core), `crates/kest-py` (thin PyO3 `cdylib`), `packages/kest-runtime` (minimal async Python SDK + boundary adapters), `packages/kest-devtools` (secondary `kest` CLI, audit tooling, unsigned templates, copy-installed skills), and `v2.1+` extensions (`crates/kest-cli`, Postgres/Redis/WORM drivers, `ext_authz` gateway) strictly separated. Never hoist CLI/audit tooling or pytest tripwires into `packages/kest-runtime`.
- **Sans-IO Pure-Data Kernel:** `kest-kernel` MUST NOT invoke language-runtime callbacks across FFI (zero Rust-to-Python callbacks). Host SDKs perform network/disk I/O asynchronously and pass pure bytes/structs to `kest-kernel` with the GIL released.
- **Zero Hidden Globals:** Encapsulate runtime dependencies (keys, `TrustBundle`, policy engine, `LineageStore`) inside scoped `KestRuntime` instances. Never re-introduce module-level `configure()` globals or process-wide trace dicts.
- **No Mock Hacks in Production:** Test doubles, in-memory stores, and ephemeral `kest dev-keygen` fixtures belong strictly under `tests/` or `packages/kest-devtools`.
- **Manifest Schema Parity:** Any Rust kernel change to `Manifest`, `ToolSpec`, `ZoneMode`, `AgentCharter`, `SignerKey`, or `quarantine_schemas` rules MUST update `schemas/manifest.v2.schema.json` and pass `packages/kest-devtools/tests/test_manifest_schema.py` in the same change.
