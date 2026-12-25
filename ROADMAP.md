# Kest Public Roadmap (2026 Q4 – 2027 Q4)

This roadmap outlines what Kest plans to build—and explicitly will **not**
build—over the next 12+ months. Priorities may shift based on community
feedback, security advisories, and real-world agent integration requirements.

For completed releases, see [`CHANGELOG.md`](CHANGELOG.md).

---

## Planned Milestones

### `v2.0.x` — Hardening, Supply Chain & OpenSSF Silver (2026 Q4 – 2027 Q1)
- Maintain clean dependency hygiene across Rust, Python, and Website lockfiles
  via monthly batched Dependabot updates, OSV-Scanner, `cargo-audit`,
  `cargo-deny`, `pip-audit`, and `bun audit`.
- Track and resolve upstream `RUSTSEC-2026-0543` (uncompiled transitive `chrono`
  entry via `serde_with`, tracked in
  [#133](https://github.com/eterna2/kest/issues/133)).
- Advance reproducible wheel/crate builds and cryptographic git tag signing
  (`git tag -s`), plus optional DCO adoption for external contributions.
- Onboard at least one co-maintainer to improve project bus factor and access
  continuity ([`GOVERNANCE.md`](GOVERNANCE.md)).
- Expand `cargo-fuzz` targets across `cedar-policy` evaluation, JWS header
  validation, and Merkle DAG verification.

### `v2.1` — Ledger Lifecycle, Policy Authoring Ergonomics & Adapter Coverage (2026 Q4 – 2027 Q2)
- **Shipped in `v2.1.0` / `v2.1.1`** — SQLite ledger lifecycle, durability & SIEM export:
  **Phase A** Whole-DB Generation Rotation (`gen-NNNNNN.db` + `CURRENT`), signed
  `segment_meta` continuity chains, O(1) expired-session sealing, two-stage disk
  caps with drain headroom, cloud-SDK-free `ArchiveSink` / `backup_live_state()`,
  and multi-segment `kest verify` / `kest explain`; **Phase B** detached
  second-level SIEM tailer with `OtlpHttpJsonLogSink` and `OtelLogExporterSink`.
- **Deferred to future release** — SDK simplification & ergonomic integration
  patterns (e.g., decorators / reduced boilerplate).
- Policy diff & simulation tooling in `kest-devtools` (explain *why* a proposed
  Cedar or Manifest v2 change affects recorded ledger sessions before rollout).
- Additional first-class Python framework adapters (e.g., OpenAI Agents SDK,
  PydanticAI, CrewAI) built on the same zero-I/O Rust kernel contract.
- Expanded `kest audit static` rules for common bypass patterns and adapter
  misconfigurations.
- Improved Shadow-to-Enforce analytics (aggregated denial-code histograms and
  readiness reports derived from SQLite WAL ledgers).

### `v2.2` — Stateless Cloud-Native Deployments, PostgreSQL Store & Cross-Service MCP (2027 Q2 – Q3)
See the umbrella HLD in [`docs/designs/v2.2-stateless-deployments-and-mcp-verifier.md`](docs/designs/v2.2-stateless-deployments-and-mcp-verifier.md), finalized Spec 1 brief in [`docs/designs/v2.2-postgres-store-concepts-brief.md`](docs/designs/v2.2-postgres-store-concepts-brief.md), and approved Spec 1 design in [`docs/designs/postgres-coalesced-store.md`](docs/designs/postgres-coalesced-store.md):
- **Shipped in `v2.2.0` — Spec 1 (`PostgresCoalescedStore` & Postgres/JSONL Audit Verification)**: Reference `SessionStateStore` / `LineageStore` backend (`kest-runtime[postgres]`, `psycopg[binary,pool]>=3.2`) for stateless multi-replica agent and MCP `Deployment`s / Cloud Run / ECS across AWS RDS/Aurora, Databricks Lakebase, Supabase (Supavisor), Neon, and OSS PostgreSQL — zero runtime DDL (`kest db schema --backend postgres`), partition-ready append-only `ledger_entries` (backup/retention/SIEM delegated to the database/platform layer), out-of-band `SKIP LOCKED` hot-state pruning, and read-only Postgres + stdlib JSONL `kest verify`/`explain` with scoped completeness reporting (`completeness_scope`).
- **Shipped / Implementing in `v2.3` — Spec 2 (Stateless MCP & Cross-Service MCP Wire Protocol)**: See [`docs/designs/v2.3-stateless-mcp-wire-protocol.md`](docs/designs/v2.3-stateless-mcp-wire-protocol.md) — end-to-end `Kest-Approval` forwarding (`target_aud`), compact signed `Kest-Receipt` (`application/kest-receipt+jws`) in `CallToolResult._meta`, length-prefixed `mcp:` session isolation, dual-channel Streamable HTTP / `stdio` verification, and zero-DB Option A `StatelessMcpVerifier` for read-only, non-egressing MCP servers, plus enhanced OpenTelemetry telemetry maintaining zero payload/secret leakage.

### `v2.3` — Enterprise Federation & Signer Integrations (2027 Q3 – Q4)
- Reference KMS / HSM signer integrations (AWS KMS, GCP Cloud KMS, Vault) for
  `TrustBundle` manifest, policy, and single-use approval signing without
  exporting private key material.
- Multi-bundle / federated trust-anchor rotation guides for platform security
  teams managing fleets of heterogeneous agents.
- Formalize stability guarantees and migration guide ahead of any future `v3.0`
  design cycle.

---

## Non-Goals (What Kest Will Not Do)

To preserve Kest's determinism, latency, and security guarantees, the project
explicitly does **not** intend to:

1. **Require a hosted SaaS control plane or sidecar proxy** — Enforcement stays
   in-process and offline-capable with zero mandatory external network calls.
2. **Use probabilistic LLM judges in the authorization hot path** — Policy and
   Stage 1B invariant evaluation remains strictly deterministic in pure Rust.
3. **Add I/O, networking, filesystem access, or FFI callbacks inside
   `crates/kest-kernel`** — All side effects stay strictly in host runtimes.
4. **Add silent fail-open fallbacks or invariant bypass flags** — Missing
   manifests, invalid signatures, expired windows, or unreachable stores always
   fail closed (`KestDeniedError`).
5. **Store raw prompts, tool payloads, or secrets in telemetry or ledger
   records** — Ledgers store cryptographic digests, structural metadata, and
   signed decisions only.
6. **Resume feature or security support for legacy `v0.3.x`** — Historical
   `v0.3` remains preserved read-only at git tag
   [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1).
