# Changelog

All notable changes to Kest are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.3.0] - 2026-12-26

### Added

- **Cross-Service MCP `McpCall` Wire Protocol & Receipts (`v2.3` Spec 2)**: Added `McpCall` evaluation and signed outbound `_meta["Kest-Receipt"]` attestations (`finalize_mcp_receipt`, `compute_mcp_response_sha256`, `evaluate_mcp_server_response`, `inspect_mcp_two_phase_response`) across `crates/kest-kernel` and `crates/kest-py`, plus `schemas/manifest.v2.schema.json` support for `schema_version: "2.3"`, charter `store_mode` (`"durable"` | `"stateless_verifier"`), and tool `remote_aud`. Added golden vector `11_cross_service_mcp_receipts.json` and 3 new `DenialCode` variants (`RECEIPT_MISSING`, `RECEIPT_VERIFICATION_FAILED`, `STATELESS_STORE_REQUIRED`; `33` total).
- **Zero-DB `StatelessMcpVerifier` (Option A)**: Exported `StatelessMcpVerifier` from `kest` and `kest-runtime` for internal read-only MCP wrappers with zero database and no ledger signer key. Enforces Option A charter invariants (`mutation_class: "none"`, `egress_class: "none"`, `max_depth: 0`, `allow_ephemeral_children: false`, no `approval_jws`, no `remote_aud` chaining), caller PoP TTL `<= 30s`, pure-Rust lineage/PoP/policy/two-phase response verification, and signed `_meta["Kest-Receipt"]` responses (`witnessed_peer: null`) folded by the calling agent's durable store.
- **Durable MCP Partitions, Runtime Call Helpers & Cross-Service BDD**: Added `guard_mcp_call(...)` and `_mcp_wire.py` with isolated caller session IDs (`mcp:<len>:<issuer_id>:<session_id>`), `Kest-Approval` forwarding, `KestMcpClient.call_tool(..., permit=permit)` receipt verification, `WitnessedPeer` anchoring across SQLite/PostgreSQL/Memory stores, `kest-devtools` `policy_check` and `explain` replay updates, and `10` new Outside-In BDD scenarios in `tests/bdd/test_uj_mcp_v23.py` (`48` total BDD tests).
- **`postgres-workbench` `v2.3` Demo, Video Pipeline & Engineering Blog**: Expanded `examples/end-to-end/postgres-workbench/` to `7` tools and `5` agents demonstrating both MCP modes (`mcp-ro` zero-DB + `mcp-durable` PostgreSQL partition) with a sanitized `MCP Logs` UI tab, added the Part 2 `18`-turn video pipeline (`kest_v2_3_part2_demo.mp4`, published at `https://youtu.be/0yrtUyJjWqM`), and published the `v2.3` engineering blog post (`kest-v2-3-stateless-and-durable-mcp`).

### Changed

- **Docs, Architecture & Home Page Sync for `v2.3`**: Updated `website/src/content/docs/guides/mcp-v2.md` (with `StatelessMcpVerifier`, `v2.3` snippet, and metadata-only log hygiene), `website/src/content/docs/architecture/overview.mdx`, `website/src/components/KestHowItWorks.astro` (SQLite WAL / PostgreSQL `14+` / stateless MCP), `examples/README.md`, `examples/snippets/mcp-server/main.py`, the `kest-app-integrate` `mcp-v2` skill reference, and `website/src/pages/index.astro` (`33` denial codes, `48` BDD specs, `14` runnable examples, and the 3 deployment-mode cards).

## [2.2.1] - 2026-12-23

### Fixed

- **SQLite, PostgreSQL & Memory Store Parity**: Reconciled JTI, watermark, readiness, pruning, and shutdown semantics across `SqliteCoalescedStore`, `PostgresCoalescedStore`, and `InMemoryCoalescedStore` via shared helpers in `stores/_engine.py`, added defense-in-depth append-only PostgreSQL triggers, enforced strict 64-character hex SHA-256 and `"sealed_ro"` checks in `acknowledge_archived()`, added `has_entry(session_id, entry_id) -> bool` across all three stores, and expanded cross-backend parity coverage (`test_store_parity.py`).
- **Rust Kernel Spec Tightening**: Enforced `ApprovalClaims.schema_version == "2.0"` (`APPROVAL_SIGNER_UNTRUSTED`), locked sessions in `enforce` mode when conflicting observed zones exist across `ToolCall`/`HandoffOut`/`ResultReturn`, and validated closed enums for `sensitivity`, `egress_class`, `mutation_class`, `allowed_egress_classes`, and `allowed_mutation_classes` in `manifest.rs`.
- **Runtime, Adapter & CLI Fixes**: Auto-called `permit.inspect_response(...)` for `two_phase` tools in `KestToolNode`, added cyclic co-resident witness resolution in `kest verify`, emitted `tool_classifications` in `kest audit static --json`, added `DenialCode.__str__` in `kest_kernel` type stubs, and aligned `coordinator.py` and starter `fixtures.json` templates.
- **Developer Guides & Documentation Accuracy**: Audited and corrected all 18 developer guides on `kest.sh` (removed banned private `internal_io_scope()` guidance, added `COLLATE "C"` to JSONL export SQL, fixed rolling-update `sign_pop` digests, documented `clock=` override and double-`inspect_response` caveats, corrected `examples.md` denial codes, fixed SQLite restore runbook variables, and added Quickstart TL;DR checklists and cross-links).

### Changed

- **Two-Tier Examples Layout & `postgres-workbench`**: Reorganized `examples/` into 11 self-contained single-file `examples/snippets/` (adding `cedar-forbid-override`, `two-phase-zone-barrier`, `break-glass-approval`, and `quarantined-subagent-return`) and 3 `examples/end-to-end/` apps (renaming `openrouter-golden-e2e` to `postgres-workbench`), preserving existing `/examples/<slug>/` routes on `kest.sh`.
- **Reproducible Video Studio & 2-Part Engineering Walkthrough**: Checked in video generation prompts, storyboards, and scripts alongside the 2-part `kest.sh` blog walkthrough series and updated `VideoEmbed`/`SeriesNav` components.
- **Internal Package Version Floors**: Raised workspace inter-package dependency floors (`kest` → `kest-runtime` / `kest-devtools`, `kest-devtools` → `kest-runtime`, `kest-runtime` → `kest-kernel`) and `kest-py` → `kest-kernel` pin to `2.2.1`.

## [2.2.0] - 2026-12-20

### Added

- **Stateless Multi-Replica PostgreSQL Store (`PostgresCoalescedStore`)**: Added optional `kest[postgres]`, `kest-runtime[postgres]`, and `kest-devtools[postgres]` extras (`psycopg[binary,pool]>=3.2`, lazily exported with `PruneResult` eagerly exported) for horizontally scaled `Deployment`s, Cloud Run, ECS, and shared MCP servers behind transaction-mode poolers (`prepare_threshold=None`, `min_size=0`, caller-injected `AsyncConnectionPool` with `owns_pool=False`, and `PostgresCoalescedStore.from_conninfo(...)`). Supports AWS RDS/Aurora, Databricks Lakebase, Supabase (Supavisor), Neon, and OSS PostgreSQL `14+` with zero cloud SDK dependencies.
- **Zero-DDL Provisioning & Least-Privilege PostgreSQL Schema (`kest db schema`)**: Added `kest db schema --backend postgres [--schema kest] [--partitioned]` generating 9 schema-qualified tables (`kest_schema_version`, 7 `agent_id`-keyed mutable hot tables, and partition-compatible append-only `ledger_entries` with composite `PRIMARY KEY (created_at_utc, entry_id)` and no `tx_id xid8`), commented 3-role least-privilege grants (`REVOKE UPDATE, DELETE, TRUNCATE` on `ledger_entries`), commented `agent_id = current_user` RLS policies, and 8 companion `kest_verifier_select_<table>` policies for managed PostgreSQL non-superusers without `BYPASSRLS`.
- **Read-Only PostgreSQL & Snapshot JSONL Forensics (`kest verify` / `kest explain`)**: Extended `kest verify` and `kest explain` with `--pg-dsn-env` (single `REPEATABLE READ READ ONLY` transaction), seekable stdlib `--jsonl` (with optional `--session-state-jsonl` and `--unpersisted-heads-jsonl`), cross-mode witnesses (`--witness-pg-dsn-env`, `--witness-jsonl`, `--witness-schema`, `--witness-agent-id`), `--agent-id` / `--session-id` / `--since` / `--until` scoping, `--allow-archived-prefix`, `archived_prefix_sessions`, and `completeness_scope` (`"active_heads_checked"` | `"intra_session_only"`). Enforces `_check_issuer_kid_partition` strictly after Rust signature verification, fail-closed active-head checks on `next_seq <= 0` / empty `root_hash`, `(source_id, display_label, agent_id)` witness partitioning, and multi-hop co-resident witness resolution.
- **Shared Pure State-Machine Engine, Lease Fencing & Production Guides**: Extracted pure transition/validation helpers in `stores/_engine.py` shared by sync SQLite and async PostgreSQL without `asyncio.to_thread` wrapping; added `TxBackend.delete_inflight(...) -> int` reclaimed-lease fencing (`DenialCode.EXECUTION_PERMIT_MISSING`), post-lock `clock_timestamp()` authority, `FOR UPDATE SKIP LOCKED` hot-state pruning (`prune_expired()`), shared `stores/_scrub.py` (`postgres(ql)://` and libpq credential scrubbing), 4 new OTel metrics plus optional `kest.store_backend` span attribute, 6 live PostgreSQL Outside-In BDD CUJs (`UJ-PG-01`..`UJ-PG-06`), PG14/PG17 + PgBouncer CI matrix, and expanded production guides for PostgreSQL, SQLite, rollout, and forensics.

### Changed

- **`KestRuntime` Clock Forwarding**: `KestRuntime.__init__` / `from_bundle` now forwards raw `clock=clock` (`None` when omitted) to `store.configure_identity(...)` so `PostgresCoalescedStore` uses PostgreSQL server `clock_timestamp()` as clock authority while preserving explicit store clocks and `worker_instance_id`s.
- **Coordinator Telemetry & Lease Fencing Hygiene**: Replaced hardcoded `store_name="sqlite"` with `getattr(self.store, "backend_name", "unknown")`, scrubbed store error details via `scrub_store_error`, skipped redundant `get_epoch_watermarks()` calls when `existing` is already loaded, mapped missing post-response snapshot rows to `DenialCode.EXECUTION_PERMIT_MISSING` (`kest_lease_reclaimed_late_arrivals_total`, not `kest_store_errors_total`), and included all unresolved peer `inflight_intents` rows in post-response Chinese Wall conflict checks.
- **Internal Package Version Floors**: Raised workspace inter-package dependency floors (`kest` → `kest-runtime` / `kest-devtools`, `kest-devtools` → `kest-runtime`, `kest-runtime` → `kest-kernel`) to `>=2.2.0,<3.0.0` so `kest[postgres]==2.2.0` always resolves matching `kest-runtime` and `kest-kernel` releases.

## [2.1.1] - 2026-12-20

### Fixed

- **Release Workflow Wheel Metadata Verification**: Updated `.github/workflows/release.yml`, `release-kest-runtime.yml`, and `release-kest-devtools.yml` to accept any `>=2.x.y,<3.0.0` internal dependency floor via regex (fixing the `v2.1.0` wheel verification failures for `kest`, `kest-runtime`, and `kest-devtools` after raising floors to `>=2.1.0,<3.0.0`), enabling a unified 4-package `v2.1.1` PyPI and immutable GitHub Release.
- Updated the pre-release docs verification step label across all four release workflows to accurately reflect `9` runnable examples.

## [2.1.0] - 2026-12-20

### Added

- **SQLite Ledger Lifecycle — Phase A (Rotation, Durability & Bounded Disk)**:
  - Opt-in **Whole-DB Generation Rotation** (`RotationConfig`) in `SqliteCoalescedStore` managing `<db_path>.segments/` (`gen-NNNNNN.db`, `CURRENT` pointer, and single-writer OS advisory lock `.kest.lock`), preserving single-transaction WAL atomicity and zero-config single-file compatibility when unconfigured.
  - JWS-signed `segment_meta` digest-chain verification in `crates/kest-kernel` (`SegmentMetaClaims`, `verify_segment_meta`, `verify_ledger_chain_with_options`) with PyO3 bindings and stubs in `crates/kest-py`, propagating `store_id`, `agent_id`, and `worker_instance_id` without modifying `DenialCode` (30 variants), `VALID_EVENT_KINDS`, or entry JWS `schema_version: "2.0"`.
  - O(1) expired-session sealing via embedded creation timestamps (`sess-<unix_sec_10d>-<rand32>`), monotonic `max_pruned_created_utc` watermark, and bounded-TTL `session_tombstones`, rejecting expired-session reuse with `DenialCode.SESSION_LOCKED`.
  - Two-stage disk pressure enforcement (`soft_max_disk_bytes` warning / `max_disk_bytes` hard fail-closed with `DenialCode.LEDGER_WRITE_FAILED` and reserved `drain_headroom_bytes` for in-flight drains and `INDETERMINATE` recoveries), plus `store.health_status()` and ledger pressure telemetry.
  - Cloud-SDK-free archival and backup primitives: idempotent `ArchiveSink` protocol (unlinking sealed `journal_mode = DELETE` segments only after confirmed archival acknowledgment) and `await store.backup_live_state(dest_path)` using SQLite's online backup API.
  - Multi-segment offline verification and forensics in `kest verify` and `kest explain`: repeatable `--ledger` flags, rotated directory and nested archive discovery, rotated `--witness-ledger` peer support, whole-segment deletion/reordering/swap detection, and `--allow-archived-prefix` for partial-prefix archive audits.
- **SQLite Ledger Lifecycle — Phase B (Second-Level SIEM Streaming)**:
  - Optional detached background `asyncio.Task` tailer over `(generation, rowid)` (`LedgerLogSink`) delivering committed signed JWS decisions with `trace_id` correlation, closing read transactions before network I/O, and decoupling cursor acknowledgment from local segment deletion.
  - Built-in OTLP adapters: `OtlpHttpJsonLogSink` (direct HTTP/JSON) and `OtelLogExporterSink` (OpenTelemetry `LogExporter` bridge), without adding `opentelemetry-sdk` or cloud storage SDKs to `kest-runtime` dependencies.
- **Shared-Store Subagent Opt-In (`bind_store_identity`)**: Added keyword-only `bind_store_identity: bool = True` to `KestRuntime.__init__` and `KestRuntime.from_bundle` so in-process child subagent runtimes can explicitly share a parent's already-bound `SqliteCoalescedStore` without relaxing single-owner enforcement by default.
- **Operations Documentation & Runnable Example**: Added the `guides/sqlite-ledger-operations` guide covering PVC/StatefulSet deployment, rotation, archival, online backup, `/readyz` health probes, multi-segment verification, and SIEM export; added the 9th offline runnable example [`examples/sqlite-ledger-lifecycle/`](examples/sqlite-ledger-lifecycle/main.py) synced verbatim to `kest.sh`; and updated all 16 developer guides and 6 API reference pages.

### Changed

- **SQLite Schema Migrations (Non-Breaking)**: Added `session_state.root_hash` persistence (fixing `seq = 0` rotation fallback), `unpersisted_handoff_heads`, `epoch_watermarks.max_pruned_created_utc`, `session_tombstones`, `segment_meta`, `tailer_cursor`, and unsigned `ledger_entries.trace_id` correlation column.
- **Breaking — Single-`agent_id` Store Enforcement**: `SqliteCoalescedStore` now enforces a single persistent `agent_id` per store stream (failing closed on mismatch against persisted store identity) to prevent cross-agent segment collisions and misattributed archives/SIEM events. In-process child subagent runtimes sharing a parent store must pass `bind_store_identity=False`.
- **Breaking — `SessionStateStore.get_snapshot` Optional Kwargs**: Updated the `SessionStateStore.get_snapshot` protocol signature with optional keyword arguments (affecting custom external implementations or strict test doubles that implement the protocol without accepting them).
- **Internal Package Version Floors**: Raised workspace inter-package dependency bounds (`kest` → `kest-runtime` / `kest-devtools`, `kest-devtools` → `kest-runtime`, `kest-runtime` → `kest-kernel`) to `>=2.1.0,<3.0.0`.

## [2.0.1] - 2026-12-19

### Added

- **Manifest v2 JSON Schema**: Published the canonical Draft 2020-12 schema at `schemas/manifest.v2.schema.json` (synced to `https://kest.sh/schemas/manifest.v2.schema.json`), human-readable reference docs at `/reference/manifest-schema/`, bundled copy inside `kest-policy-draft`, and parity validation tests.
- **Agent Skills Coding Patterns & `npx skills add` Support**: Added coding-pattern reference guides across all three bundled Kest skills (`kest-app-integrate`, `kest-policy-draft`, `kest-ledger-analyze`), documented `npx skills add` installation alongside `kest skills install`, and added internal repository curation guidelines (`website-curation`).
- **Developer Guides & Runnable Examples**: Expanded the website Developer Guide to 15 pages across 3 progressive groups, linked the Engineering Blog across Starlight navigation, and added the 8th runnable example `examples/ci-audit-and-policy-check`.
- **Security & Supply-Chain Tooling**: Added Google OSV-Scanner CI gate (`.osv-scanner.toml`), Ruff `S` (`flake8-bandit`) linting, `crates/kest-kernel/fuzz/` `cargo-fuzz` harness, Syft CycloneDX SBOMs (`sbom-*.cdx.json`) with `.intoto.jsonl` provenance bundles and immutable GitHub Release automation, and `.greptile/config.json`.

### Changed

- **Dependency Upgrades**: Upgraded Rust (`base64 0.23.1`, `sha2 0.11.3`, `serde_json_canonicalizer 0.4.1`), Python (`uv.lock`), and Website (`css-what >=8.1.0`) dependencies.
- **Runtime & CLI Hardening**: Replaced production `assert` checks with explicit `RuntimeError` in `kest-runtime` (`coordinator.py`, `httpx_transport.py`) and `kest-devtools` (`cli.py`, `static_scan.py`), and updated `HarnessName` to `StrEnum`.
- **Repository & Security Governance**: Reorganized `README.md`, switched Dependabot to monthly batched updates (ignoring incompatible `typescript >=7.0.0` in `website/`), and updated `SECURITY.md` with private vulnerability reporting links.

### Fixed

- Corrected `KestMcpClient.prepare_call_headers(..., params=call_args)` usage across `examples/mcp-server/main.py`, `README.md`, and `website/src/content/docs/guides/mcp-v2.md`.
- Fixed `packages/kest-devtools/scripts/validate_skills.py` to strip fenced code blocks and inline code before matching Markdown links.

### Removed

- Removed legacy `archived/v0.3/` directory from active branches (preserved at git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1)), clearing 300 legacy Dependabot alerts and 284/285 Scorecard OSV findings.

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
