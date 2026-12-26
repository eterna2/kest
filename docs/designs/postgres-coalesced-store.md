# PostgreSQL Coalesced Store & Audit Verification

* **Author:** Eterna2
* **Status:** Approved
* **Date:** 2026-12-20

## Overview

This specification defines **Kest v2.2 Spec 1**: adding an asynchronous `PostgresCoalescedStore` backend to `packages/kest-runtime` and extending `kest verify` and `kest explain` in `packages/kest-devtools` to verify PostgreSQL databases and standard-library JSONL exports.

Multi-replica Python AI agents and MCP servers can then run as stateless containers (Kubernetes `Deployment`, Cloud Run, ECS) without a `StatefulSet` or persistent volume claim, backed by AWS RDS and Aurora, Databricks Lakebase, Supabase (Supavisor), Neon, or self-hosted PostgreSQL `14+` behind transaction-mode connection poolers.

`crates/kest-kernel`, `crates/kest-py`, `DenialCode` (30 variants at `v2.2.0`; 33 in `v2.3` Spec 2), and JWS `schema_version: "2.0"` remain unchanged in Spec 1. `SqliteCoalescedStore` remains the primary backend for local development, demos, CLI or desktop agents, and single-host deployments. Cross-service MCP wire changes (`Kest-Approval` forwarding, signed `Kest-Receipt` return metadata, and zero-DB Option A `StatelessMcpVerifier`) are implemented in [`v2.3-stateless-mcp-wire-protocol.md`](./v2.3-stateless-mcp-wire-protocol.md).

## The Problem

Production teams deploying Python AI agents and MCP servers on stateless cloud platforms hit five limitations with the `SqliteCoalescedStore`-only runtime and CLI:

1. **StatefulSet and single-volume lock-in:** SQLite requires a local POSIX filesystem. Running multiple agent or MCP replicas forces operators onto `StatefulSet`s with `ReadWriteOnce` volumes, blocking horizontal autoscaling, rolling updates, and serverless runtimes such as Cloud Run.
2. **Cross-replica split-brain risk:** Without a shared transactional state store, independent replicas cannot enforce taint propagation, Chinese Wall (`CoI`) exclusivity, single-use `approval_jti` and `pop_jti` replay rejection, monotonic epoch watermarks, or crash-safe `PreCallIntent` durability across a fleet.
3. **Single-writer engine, contention, and pooler mismatches:** `TxBackend` in `packages/kest-runtime/src/kest_runtime/stores/_engine.py` is synchronous and assumes SQLite locking semantics. Wrapping a synchronous PostgreSQL driver in `asyncio.to_thread` exhausts Python's default thread pool on low-vCPU containers (6 threads on a 2-vCPU Cloud Run instance) once more than 6 DB calls run concurrently. Pure `DENY` commits advance `next_seq` and `tip_hash` without advancing `state_version`, so optimistic compare-and-swap on `state_version` forks the ledger chain. Global `SELECT COUNT(*)` checks, unguarded singleton `epoch_watermarks` updates, and inline `lazy_prune()` degrade throughput and add row contention; separately, session-level `SET search_path` and session-scoped prepared statements fail behind transaction-mode poolers.
4. **Least-privilege DDL and partitioning constraints:** Production application roles rarely hold DDL privileges, and Kest should not manage cold exports, archival, or deletion of `ledger_entries`. Global `PRIMARY KEY (entry_id)` or `UNIQUE (session_id, seq)` constraints prevent PostgreSQL declarative range partitioning on `created_at_utc`, leaving high-volume deployments (illustrative estimate: `2 rows/call × ~2.5–3.5 KB/row including indexes × 100 calls/s × 86,400 s/day ≈ 45–60 GB/day` unarchived) unable to partition without replacing constraints.
5. **SQLite-coupled verification and overstated completeness:** `kest verify` and `kest explain` accept only SQLite files today, and both `verify.py` and `explain.py` force `allow_archived_prefix` to `False` whenever SQLite `segment_meta` is absent. Reporting a bare boolean `completeness_verified: true` from mutable `session_state` rows also overstates what database-internal verification can prove against privileged whole-session deletion or database rollback.

## Goals

* Implement `PostgresCoalescedStore` in `packages/kest-runtime` under optional extra `kest-runtime[postgres]` (`psycopg[binary,pool]>=3.2`; `PostgresCoalescedStore` lazily exported, `PruneResult` eagerly exported) implementing `SessionStateStore` and `LineageStore` with threat-model parity against `SqliteCoalescedStore`.
* Extract pure-Python validation, taint/zone, lease-recovery, and signing helpers from `stores/_engine.py` so `SqliteCoalescedStore` (sync) and `PostgresCoalescedStore` (async) share one state machine without `asyncio.to_thread` wrapping.
* Enforce per-session serialization under `READ COMMITTED` using `psycopg` v3 extended-query pipelining (`conn.pipeline()`), `SELECT ... FOR UPDATE`, transaction-scoped `pg_advisory_xact_lock` on unseen sessions (`seq = 0`, re-reading `session_state` with `FOR UPDATE`), conditional JTI replay checks that commit signed `DENY` entries, and post-response `inflight_intents` lease fencing (`DenialCode.EXECUTION_PERMIT_MISSING`).
* Support PostgreSQL `14+` across AWS RDS/Aurora, Databricks Lakebase, Supabase (Supavisor), Neon, and OSS PostgreSQL via caller-injected `AsyncConnectionPool` (primary IAM/OAuth seam, no cloud SDKs in Kest) and `PostgresCoalescedStore.from_conninfo(...)` with pooler-safe defaults (`prepare_threshold=None`, `min_size=0`, `max_lifetime=600.0`, `pool_timeout=5.0`, `owns_pool`).
* Key shared-schema `{schema}` tables by `agent_id` (qualifying every statement as `{schema}.<table>`, without `SET search_path`) and ship the new `kest db schema --backend postgres [--schema kest]` command printing idempotent DDL, `kest_schema_version`, commented/templated 3-role least-privilege grants, optional `current_user`-bound RLS guidance, and partition-compatible `ledger_entries` (without `tx_id xid8`).
* Anchor store TTL, lease expiry, JTI expiry, and pruning to PostgreSQL `clock_timestamp()` fetched once per transaction (retaining explicit test clocks via `clock_override`), and replace inline `lazy_prune()` with out-of-band atomic `SKIP LOCKED` `prune_expired()` plus traffic-driven opportunistic post-commit pruning.
* Extend `kest verify` and `kest explain` with read-only live PostgreSQL (`--pg-dsn-env`, one `REPEATABLE READ READ ONLY` transaction) and standard-library JSONL exports (`--jsonl`, optional `--session-state-jsonl` and `--unpersisted-heads-jsonl`), honoring `--allow-archived-prefix`, executing all cryptographic and `witnessed_peer` verification in `crates/kest-kernel`, and reporting `completeness_scope`.
* Close runtime hygiene gaps: generalize credential scrubbing into `stores/_scrub.py` covering `postgres(ql)://` DSNs and libpq keys, replace hardcoded `store_name="sqlite"` and redundant `get_epoch_watermarks()` calls in `coordinator.py`, align `configure_identity()` and `health_status()` with `SqliteCoalescedStore` (`sqlite_store.py:3832`), add `async check_readiness() -> bool` on `PostgresCoalescedStore`, scope `internal_io_scope()`, and emit `otel.py`-consistent `snake_case` metrics.
* Verify against PostgreSQL `14`, PostgreSQL `17`, and PgBouncer `pool_mode = transaction` in `.github/workflows/ci.yml` while keeping `kest-runtime`'s `--cov-fail-under=85` gate passing.

## Non-Goals

* Adding a Redis/Valkey backend or a separate 3-operation `KestVerifier` state store.
* Changing cross-service MCP wire protocols (`Kest-Approval` forwarding, signed `Kest-Receipt` return metadata, or zero-DB Option A `StatelessMcpVerifier`); covered by **v2.3 Spec 2** ([`v2.3-stateless-mcp-wire-protocol.md`](./v2.3-stateless-mcp-wire-protocol.md)).
* Embedding cloud-provider IAM/OAuth token-refresh frameworks or cloud SDK dependencies inside Kest.
* Running DDL at runtime, requiring extensions (`pg_partman`, `pg_cron`), logical replication slots, `LISTEN`/`NOTIFY`, session-level `pg_advisory_lock`, `SET search_path`, or Kest-managed archival/deletion of `ledger_entries`.
* Running in-process background SIEM polling or creating a `kest_siem_outbox` table (`KestTelemetry` continues to emit spans and metrics; SIEM shipping is delegated to the database/platform layer).
* Adding a `tx_id xid8` column or `pg_snapshot_xmin` polling cursor.
* Supporting CSV `COPY` exports, Parquet/`pyarrow` export reading, or CLI `module:callable` credential callbacks.
* Modifying `crates/kest-kernel`, `crates/kest-py`, `DenialCode`, or JWS `schema_version: "2.0"`.
* Replacing `SqliteCoalescedStore` for local development, demos, CLI/desktop agents, or single-host deployments.

## Open Questions

None.

## Critical User Journeys (CUJs)

### CUJ 1: Stateless Multi-Replica Agent Behind a Transaction-Mode Pooler

* **Given:** Multiple Python agents run as stateless replicas backed by PostgreSQL `14+` behind PgBouncer, Supavisor, or RDS Proxy in transaction mode, sharing a provisioned `{schema}` keyed by `agent_id`.
* **When:** Multiple replicas simultaneously create unseen sessions (`seq = 0`), submit concurrent `ALLOW` and `DENY` tool calls for the same `(agent_id, session_id)`, trigger a Chinese Wall zone transition, and replay an already-consumed `approval_jti` or `pop_jti` across different pods.
* **Then:** Transaction-scoped `pg_advisory_xact_lock` plus `SELECT ... FOR UPDATE` on re-read serializes unseen session creation, per-session row locks keep `(seq, parent_hashes)` chains contiguous across `ALLOW` and pure-`DENY` commits, cross-pod taint and Chinese Wall rules deny conflicting calls, and conditional `consumed_jtis` claims record signed `DENY` audit entries (`APPROVAL_REPLAYED` / `TOKEN_ROLLBACK_DETECTED`) with no pooler prepared-statement or `search_path` errors.

### CUJ 2: Managed Cloud IAM/OAuth Pool Injection & Scale-to-Zero

* **Given:** An operator deploys an agent or MCP server on AWS RDS/Aurora (IAM SigV4) or Databricks Lakebase (OAuth) with scale-to-zero enabled (`min_size=0`).
* **When:** The application constructs a `psycopg_pool.AsyncConnectionPool` with its own async connection/conninfo token-refresh hook, injects it into `PostgresCoalescedStore` (`owns_pool=False`), processes traffic across token rotations and idle wakeups, and calls `await store.close()`.
* **Then:** Kest runs query and Kest-owned pool I/O inside `internal_io_scope()`, scrubs any transient connection exception via `scrub_store_error` before setting `KestDeniedError.detail`, labels metrics with `store="postgres"`, emits no idle database queries, and leaves the caller-injected pool open on `close()`.

### CUJ 3: Zero-DDL Provisioning & Least-Privilege Runtime Enforcement

* **Given:** A DBA runs the SQL output of `kest db schema --backend postgres --schema kest` using a migration role, grants the runtime role `SELECT, INSERT` only on `ledger_entries` (revoking `UPDATE, DELETE, TRUNCATE`), and grants the verifier role `SELECT` only.
* **When:** A replica calls `await store.initialize()`, or a compromised runtime credential attempts `UPDATE`, `DELETE`, or `TRUNCATE` on `ledger_entries`, or an operator starts against PostgreSQL `< 14`, an unprovisioned schema, an empty `kest_schema_version`, or a mismatched schema version.
* **Then:** `initialize()` runs one read-only `SELECT` verifying `server_version_num >= 140000` and `kest_schema_version.schema_version == 1`, failing closed with `SESSION_STORE_UNAVAILABLE` otherwise (and closing an owned pool on failure). PostgreSQL rejects runtime mutations on `ledger_entries`. Day-one partitioned deployments (`PARTITION BY RANGE (created_at_utc)`) and create-and-swap migrations preserve identical constraint definitions.

### CUJ 4: Opportunistic Session Pruning & Lease Fencing

* **Given:** Expired `session_state` rows accumulate alongside active sessions and an in-flight `PreCallIntent` whose lease expires while its originating pod stalls (for example, during a Cloud Run CPU freeze).
* **When:** Either traffic-driven opportunistic post-commit pruning or an explicit scheduler calls `await store.prune_expired(batch_size=500)` using PostgreSQL `clock_timestamp()`, while Replica B recovers the expired lease with an `INDETERMINATE` entry and Replica A later wakes up and attempts `commit_post_response`.
* **Then:** Active sessions are never blocked by inline `lazy_prune()`, `prune_expired()` skips sessions with rows in `inflight_intents`, expired idle rows move atomically via `FOR UPDATE SKIP LOCKED` into `session_tombstones` (with tiered TTLs and `parsed_created_utc <= now_utc` watermark guarding) before deletion, and Replica A's `DELETE ... FROM inflight_intents ... RETURNING entry_id` returns `0` rows—raising `DenialCode.EXECUTION_PERMIT_MISSING` with no extra ledger row, no `kest_store_errors_total` increment, and `kest_lease_reclaimed_late_arrivals_total` incremented by `1`.

### CUJ 5: Offline JSONL & Live Read-Only Verification With Scoped Completeness

* **Given:** An auditor holds either read-only PostgreSQL access (`--pg-dsn-env`) or JSONL exports created inside one `REPEATABLE READ READ ONLY` `psql` snapshot (`row_to_json`), with older partitions optionally archived.
* **When:** The auditor runs `kest verify` or `kest explain` with `--pg-dsn-env` (optionally scoped by `--agent-id`, `--session-id`, `--since`, or `--until`) or with `--jsonl` / `--session-state-jsonl` / `--unpersisted-heads-jsonl` (and `--allow-archived-prefix` where prior partitions were archived).
* **Then:** All signature, Merkle, and `witnessed_peer` verification runs inside `crates/kest-kernel` without buffering unreferenced historical entries, JSONL preserves `null` vs. `""` and integer types via stdlib `json`, `segment_chain_verified` is `null`, `explain` preserves `causal_summary.session_state_complete: bool`, and `verify` reports `completeness_scope` as `"intra_session_only"` or `"active_heads_checked"` (plus `archived_prefix_sessions`) alongside guidance that whole-session deletion and DB rollback defense require external immutable log shipping.

## Technical Plan (Architecture)

### 1. System Data Flow, Component Topology & Key Terms

`PostgresCoalescedStore` satisfies the existing `SessionStateStore` (hot mutable authorization state) and `LineageStore` (append-only signed audit ledger) protocols in `packages/kest-runtime/src/kest_runtime/stores/base.py`. Both SQLite (synchronous) and PostgreSQL (asynchronous) share one pure-Python security state machine extracted from `stores/_engine.py`. External audit shipping and cold archival remain outside Kest in the database platform layer.

```mermaid
flowchart LR
    subgraph Replicas["Stateless Agent / MCP Replicas"]
        RT["KestRuntime"] --> CC["CoalescedCommitCoordinator"]
        CC --> ENG["Shared Pure Helpers (stores/_engine.py)"]
        ENG --> PGSTORE["PostgresCoalescedStore (internal_io_scope)"]
        ENG -.->|"local dev / single-host"| SQLITE["SqliteCoalescedStore"]
        PGSTORE --> POOL["psycopg AsyncConnectionPool (owns_pool flag)"]
    end

    POOL -->|"prepare_threshold=None, conn.pipeline()"| POOLER["Transaction-Mode Pooler (PgBouncer / Supavisor / RDS Proxy)"]
    POOLER --> PG["PostgreSQL 14+ ({schema}.* keyed by agent_id)"]

    PG -->|"WAL CDC / Synced Tables"| SIEM["External SIEM / WORM Storage"]
    PG -->|"REPEATABLE READ READ ONLY / read replica"| CLI["kest verify & kest explain"]
    PG -->|"psql row_to_json JSONL export"| CLI
    CLI --> RUST["kest-kernel (verify_ledger_chain)"]
```

#### Key Terms & Runtime Context

* **Coalesced store:** Combines mutable `SessionStateStore` tables and append-only `LineageStore` (`ledger_entries`) in one database so state updates and signed ledger appends commit atomically in a single transaction.
* **Scopes, taints, and Conflict of Interest (`CoI`):** Each call executes in a `scope_id` tracking parent scopes (`scope_parents`), limits (`scope_limits`), accumulated `scope_taints`, `observed_zones` (for shadow/conflict tracking), `coi_locks` (Brewer-Nash / Chinese Wall mutual exclusion), `is_locked` (fail-closed session freeze), and `quarantined_returns` / `quarantined_return_bytes` (subagent return caps).
* **Two-phase `INTENT -> OUTCOME / INDETERMINATE` lifecycle:** Before calling a tool, Kest flushes a write-ahead `INTENT` row plus an `inflight_intents` lease. On normal return, `commit_post_response` deletes the lease and commits `OUTCOME` (or `DENY`). If a worker stalls past `lease_expires_at_utc`, another replica recovers the lease by applying conservative worst-case taints/zone locks and writing `INDETERMINATE`; a late original worker whose `DELETE ... RETURNING` returns `0` rows raises `DenialCode.EXECUTION_PERMIT_MISSING` (reusing the frozen 30-variant enum because its backing permit reservation was reclaimed).
* **Why pure `DENY` skips `state_version`:** Every ledger entry advances `next_seq` and `tip_hash` (linking `root_hash -> ... -> tip_hash`), but non-locking pre-call `DENY` entries leave `state_version` unchanged (`_engine.py:753-868, 1006-1083`). Optimistic CAS on `state_version` alone would allow concurrent `DENY` commits to fork the chain.
* **Single-use JTIs and epoch watermarks:** `approval_jti` marks a consumed human-approval JWS (`approval_jws`); replaying it produces `APPROVAL_REPLAYED`. `pop_jti` marks a consumed workload Proof-of-Possession token; replaying it produces `TOKEN_ROLLBACK_DETECTED`. `epoch_watermarks` (`max_bundle_epoch`, `max_revocation_epoch`) blocks rollback to older signed manifests (`pinned_manifest_digest`, `pinned_policy_digest`, `pinned_bundle_epoch`).
* **Unpersisted handoff heads & `witnessed_peer`:** When an unseen `HandoffIn` is denied before session state exists, `unpersisted_handoff_heads` records its chain head without creating a full `session_state` row. During cross-agent handoffs, the child agent records a `witnessed_peer` reference pointing to the parent's `(session_id, entry_id, tip_hash)` so offline verifiers can cross-check both ledgers ("witness ledgers").
* **Generated session IDs & taint resurrection:** Generated IDs encode their creation time (`sess-<unix_sec_10d>-<hex32>`), whereas caller-supplied custom IDs do not. Advancing `pruned_watermarks.max_pruned_created_utc` (guarded by `parsed_created_utc <= now_utc`) seals pruned generated IDs permanently so an expired tainted session cannot be recreated as a fresh `seq = 0` session ("taint resurrection") after its `session_tombstones` row expires.
* **Segments & `--allow-archived-prefix`:** SQLite rotation stores signed `segment_meta` rows linking sequential database files (`segment_chain_verified: true/false`). PostgreSQL and JSONL exports have no `segment_meta` ("unsegmented", so `segment_chain_verified: null`); `--allow-archived-prefix` allows a session slice to start at `seq > 0` when older partitions were archived.
* **`internal_io_scope()` & `kest audit runtime`:** `kest audit runtime` installs a Python egress tripwire that fails unpermitted network/subprocess calls with `EXECUTION_PERMIT_MISSING`. `internal_io_scope()` (`kest_runtime/_internal_io.py:10-16`) marks Kest's own store/telemetry I/O as exempt.

### 2. Pure-Python State-Machine Extraction (`stores/_engine.py`)

`TxBackend` in `packages/kest-runtime/src/kest_runtime/stores/_engine.py:85-130` is synchronous. Wrapping a synchronous PostgreSQL driver in `asyncio.to_thread` risks saturating Python's default thread pool on low-vCPU containers (6 threads on a 2-vCPU Cloud Run instance under >6 concurrent DB calls).

Spec 1 separates pure state-machine logic from backend I/O:

* **Pure helpers & extraction scope:** `_apply_state_mutations`, `_collect_lineage_taints`, `_inflight_conflict_zone`, and `_sign_entry_jws` are already pure (`_engine.py:286, 602, 622, 642`; Ed25519 signing is an unbenchmarked order-of-magnitude ~50 µs estimate, higher for ES256). Spec 1 extracts pure counterparts for the four `TxBackend`-coupled operations: unseen-session admission checks, genesis session hydration, expired-lease `INDETERMINATE` recovery planning, and optional row-cap checks (bypassed when `max_rows is None` on PostgreSQL).
* **Shared reclaimed-lease fencing & post-prune contract:** `TxBackend.delete_inflight(entry_id)` returns affected row count (`int`).
  * On direct `store.commit_post_response` (both `_engine.py:tx_commit_post_response` and `PostgresCoalescedStore.commit_post_response` RT1), `prune_expired()` never deletes a `session_state` row with active `inflight_intents`, so `state is None` means the lease is already gone. Whenever `state is None` or `delete_inflight(entry_id) == 0`, roll back and raise `KestDeniedError(DenialCode.EXECUTION_PERMIT_MISSING, outcome_entry_id, trace_id, "inflight intent lease expired and reclaimed as INDETERMINATE")` with no extra ledger entry.
  * When evaluating the post-response Chinese Wall check after deleting `intent_entry_id`, **every remaining peer row in `inflight_intents` (`r.entry_id != intent_entry_id`)** participates regardless of `lease_expires_at_utc`—an unrecovered expired peer lease is still an unresolved reservation and must not open a `POST_RESPONSE_ZONE_VIOLATION` race window.
  * Through `CoalescedCommitCoordinator.commit_tool_response`, pre-eval `get_snapshot` (`coordinator.py:719`) raises `DenialCode.SESSION_LOCKED` if the session expired (`now_utc > expires_at_utc` with no remaining inflight intents) or was tombstoned/watermark-pruned. If `get_snapshot` returns `None` (`coordinator.py:741-744`), record `kest_lease_reclaimed_late_arrivals_total` and raise `DenialCode.EXECUTION_PERMIT_MISSING` (not `SESSION_STORE_UNAVAILABLE`). If `store.commit_post_response` raises `DenialCode.EXECUTION_PERMIT_MISSING` (`coordinator.py:800-813`), record `kest_lease_reclaimed_late_arrivals_total` before re-raising. Neither `EXECUTION_PERMIT_MISSING` nor `SESSION_LOCKED` increments `kest_store_errors_total` (`coordinator.py:438-442`).
* **Sync & async reuse:** `SqliteCoalescedStore` keeps its `TxBackend` path inside SQLite `BEGIN IMMEDIATE`; `PostgresCoalescedStore` runs the same pure helpers directly on the event loop between `psycopg` async pipelines.

### 3. PostgreSQL Schema, Multi-Agent Keying & Zero-DDL Provisioning

`POSTGRES_SCHEMA_VERSION = 1`, the schema identifier validator (`\A[a-z_][a-z0-9_]{0,62}\Z`), and the idempotent DDL template generator live in `packages/kest-runtime/src/kest_runtime/stores/_postgres_schema.py` (following the `kest-devtools -> kest-runtime` dependency direction in `.agents/rules/architecture.md:8`). The new `kest db schema --backend postgres [--schema kest] [--partitioned]` CLI command prints that SQL. Runtime pods never execute DDL, and session-level `SET search_path` is never called; every query qualifies identifiers using `psycopg.sql.Identifier(schema)`.

| Table (`{schema}.*`) | Primary Key & Secondary Indexes | Purpose & Key Invariants |
| :--- | :--- | :--- |
| `kest_schema_version` | `PK (singleton_id)` (`CHECK (singleton_id = 1)`) | Stores `schema_version INTEGER NOT NULL` (seeded to `1` with `ON CONFLICT (singleton_id) DO NOTHING`) and `applied_at_utc BIGINT NOT NULL`. No `agent_id` column. |
| `session_state` | `PK (agent_id, session_id)`; idx `(agent_id, expires_at_utc)` | Live hot session state (`BIGINT` counters/epochs/timestamps with non-negative `CHECK`, `BOOLEAN is_locked`, `TEXT *_json`). |
| `unpersisted_handoff_heads` | `PK (agent_id, session_id)`; idx `(agent_id, expires_at_utc)` | Mirrors SQLite columns plus `agent_id` (no `only_handoff_denies` column; see below). |
| `consumed_jtis` | `PK (agent_id, kind, jti)`; idx `(agent_id, session_id, expires_at_utc)`; idx `(agent_id, expires_at_utc)` | `CHECK (kind IN ('pop', 'approval'))`. Dedicated `(agent_id, expires_at_utc)` index supports `prune_expired()` range scans. |
| `epoch_watermarks` | `PK (agent_id)` | Per-agent monotonic `max_bundle_epoch`, `max_revocation_epoch`, `updated_at_utc` (`BIGINT >= 0`). |
| `pruned_watermarks` | `PK (agent_id)` | Split from `epoch_watermarks` (`max_pruned_created_utc`, `updated_at_utc BIGINT NOT NULL DEFAULT 0`) so pruning never contends with epoch advances. |
| `inflight_intents` | `PK (agent_id, entry_id)`; idx `(agent_id, session_id)` | Active `PreCallIntent` leases (`worker_instance_id TEXT NOT NULL`, `BIGINT` timestamps, `TEXT` JSON worst-case taints/zones). |
| `session_tombstones` | `PK (agent_id, session_id)`; idx `(agent_id, expires_at_utc)` | Sealed expired-session markers preventing reuse before TTL expiry. |
| `ledger_entries` | `PK (created_at_utc, entry_id)`; non-unique idx `(agent_id, session_id, seq)`; non-unique idx `(session_id, entry_id)` | Append-only signed JWS audit log (`worker_instance_id TEXT NOT NULL`, `BIGINT seq/created_at_utc`, `TEXT parent_hashes_json`, no `tx_id xid8`). `--partitioned` adds `ledger_entries_default` (`DEFAULT` partition). |

* **Partition-compatible `ledger_entries`:** PostgreSQL cannot convert a non-partitioned table in-place (`ALTER TABLE ... PARTITION BY RANGE` does not exist). Using composite `PRIMARY KEY (created_at_utc, entry_id)` and non-unique secondary indexes `(agent_id, session_id, seq)` and `(session_id, entry_id)` lets operators provision `PARTITION BY RANGE (created_at_utc)` from day one (via `--partitioned`, which also emits a `DEFAULT` partition so inserts succeed immediately) or migrate via create-and-swap without changing constraints. Ordering verification by `(agent_id, session_id, seq)` groups each session's rows across all partitions, so `kest verify` rejects duplicate `entry_id` and `seq` values within each `(agent_id, session_id)` chain. Cross-session `entry_id` collisions rely on 96-bit `ent-<24_hex>` randomness and cannot splice another session's chain because every signed JWS binds `session_id`, `seq`, and `parent_hashes`.
* **No `tx_id xid8`:** First-write XID order does not match commit order, `pg_snapshot_xmin` stalls globally on any open cluster transaction, `xid8` is cluster-local across logical restores, and CDC / Lakebase Synced Tables do not consume it. External pollers not using CDC query `WHERE created_at_utc >= watermark - overlap` and deduplicate on `entry_id`.
* **`BIGINT`, `TEXT`, and unsigned metadata:** All timestamps, sequence numbers, epochs, versions, and byte counts use 64-bit `BIGINT`. `*_json` columns stay `TEXT` (not `JSONB`) because `check_row_column_consistency` (`verify.py`) calls `json.loads(str(row["parent_hashes_json"]))` and compares parsed Python objects to signed JWS claims (`JSONB` decoding would break `str(...)` parsing). `agent_id`, `worker_instance_id`, and `trace_id` on `ledger_entries` are unsigned operational metadata outside `LedgerEntryClaims` (`crates/kest-kernel/src/types.rs`); signed `issuer_id` and `kid` inside `jws_compact` prove signer identity.
* **`unpersisted_handoff_heads` parity without `only_handoff_denies`:** Live rows in `unpersisted_handoff_heads` already bypass `has_only_unpersisted_handoff_denies` on the hot path (`_engine._hydrate_new_stored_session`), and any admitted entry or non-`HandoffIn` denial deletes the row and writes `session_state`. On the rare cold-miss path where `session_state`, `session_tombstones`, and `unpersisted_handoff_heads` are all absent while `ledger_entries` has `next_seq > 0`, run a fast-reject `EXISTS` probe checking for any non-`DENY` row for `(agent_id, session_id)` (probing `(agent_id, session_id, seq)` and reading heap `event_kind != 'DENY'` on that session's rows; raising `SESSION_LOCKED` if found) and inspect `DENY` JWS `action_kind == "HandoffIn"` only when all rows are `DENY`s—preserving full parity with `sqlite_store._SqliteTxBackend.has_only_unpersisted_handoff_denies`. Custom opaque `session_id`s lack an embedded creation timestamp and therefore probe all active partitions on this cold-miss check; generated `sess-<unix_sec_10d>-<hex32>` IDs bound the scan by `created_at_utc`.
* **Defense-in-depth append-only triggers on `ledger_entries`:** Alongside 3-role `REVOKE` grants, `_postgres_schema.py` creates `SECURITY INVOKER` PL/pgSQL function `{schema}.ledger_entries_append_only_fn()` (zero catalog lookups) plus row-level `ledger_entries_no_update_or_delete` (`BEFORE UPDATE OR DELETE`, cloned automatically to child partitions in PostgreSQL 14+) and statement-level `ledger_entries_no_truncate` (`BEFORE TRUNCATE`). Because PostgreSQL 14+ does **not** clone statement-level `BEFORE TRUNCATE` triggers to child partitions, operators creating partitions (including `--partitioned`'s `ledger_entries_default`) must attach a `BEFORE TRUNCATE` trigger to each child partition (`ledger_entries_default_no_truncate` is emitted automatically). Owners/superusers can still bypass triggers via `DETACH PARTITION`, `DROP TABLE`, `DISABLE`/`DROP TRIGGER`, `CREATE OR REPLACE FUNCTION`, or `session_replication_role = 'replica'`; external immutable log shipping remains mandatory for privileged-rollback defense.
* **Three-role grants & DB-enforced multi-agent isolation:** `kest db schema` emits 3-role grants inside `--` SQL comments so piping its output directly to `psql` executes without unbound role placeholders:
  * **migration** owns `{schema}` and executes DDL.
  * **runtime** holds `SELECT, INSERT, UPDATE, DELETE` on mutable tables, `SELECT` on `kest_schema_version`, and `SELECT, INSERT` only (with `REVOKE UPDATE, DELETE, TRUNCATE`) on `ledger_entries` (and must never receive direct `UPDATE`/`DELETE`/`TRUNCATE` grants on child partitions).
  * **verifier** holds `SELECT` only across all tables (plus commented `ALTER DEFAULT PRIVILEGES IN SCHEMA {schema} GRANT SELECT ON TABLES TO kest_verifier_role;`).
  * Agents sharing one PostgreSQL runtime role rely on application-level `WHERE agent_id = %s` predicates. When untrusted agents require DB-enforced isolation in one `{schema}`, use separate schemas/databases or separate PostgreSQL DB roles with RLS policies bound to server-authenticated `current_user`. `_postgres_schema.py` emits a commented `agent_id = current_user` RLS template covering the 8 `agent_id`-keyed tables (9 DDL tables total, excluding `kest_schema_version`), plus 8 companion commented `kest_verifier_select_<table>` policies (`FOR SELECT TO kest_verifier_role USING (true)`) because managed PostgreSQL non-superusers cannot hold `BYPASSRLS` and `kest verify` / `kest explain` would otherwise vacuously read 0 rows; lookup-table mapping variants live in the deployment guide rather than as a 10th DDL table. Never use client-settable custom GUCs such as `app.kest_agent_id` as a security boundary.
* **Fail-closed `initialize()`:** Callers must call `await store.initialize()` explicitly; `initialize()` succeeds even while `agent_id is None` (allowing `store.initialize()` before `KestRuntime(..., coordinator=CoalescedCommitCoordinator(store))` calls `configure_identity(...)`). Every per-agent method (`get_snapshot`, `get_epoch_watermarks`, `commit_*`, `update_epoch_watermarks`, `append_entry`, `read_session_entries`, `prune_expired`) requires `initialized and not closed and agent_id is not None`, failing closed with `DenialCode.SESSION_STORE_UNAVAILABLE` otherwise. `initialize()` checks `current_setting('server_version_num')::INTEGER >= 140000` and `kest_schema_version.schema_version == 1` (failing closed on missing table, `0` rows, or mismatch, and closing an owned pool on startup failure).

### 4. Concurrency, Clock Authority & Pipelined Commit Protocol

Every commit executes under `READ COMMITTED` using `async with conn.transaction():` and `psycopg` v3 extended-query pipelining (`async with conn.pipeline():`). Parameterized multi-statement `execute()` calls are never used (they fail in `psycopg` v3 with `cannot insert multiple commands into a prepared statement`). `lock_timeout_ms` (default `2000`) and `statement_timeout_ms` (default `5000`) are validated positive integers.

* **Clock authority:** When `clock_override is None` (production), `KestRuntime.__init__` passes raw `clock=None` to `configure_identity(...)` so `PostgresCoalescedStore` fetches `EXTRACT(EPOCH FROM clock_timestamp())::BIGINT` **once per transaction** inside Round-Trip 1 (and inside `get_snapshot`'s pipelined read batch, ignoring caller `now_utc`). Pods still require `±60s` NTP synchronization because `KestRuntime` evaluates JWS `exp`/`not_after` (`bundle.evaluate`) and creates `new_session()` IDs using pod wall clock.
* **Exact pipeline phases & lock order (strict deadlock-free DAG: `pg_advisory_xact_lock -> session_state FOR UPDATE`):**
  1. **Round-Trip 1 (Lock & Read Pipeline — 1 RTT):** Pipeline `SELECT set_config('lock_timeout', %s, true), set_config('statement_timeout', %s, true)` (using `f"{ms}ms"`, since `SET LOCAL` rejects `$1` bind parameters in PostgreSQL extended query protocol), lock the `(agent_id, session_id)` row in `session_state` with `FOR UPDATE`, **then** read server `clock_timestamp()` (strictly post-lock so `created_at_utc` stays monotonic across contended `seq` values and monthly partitions), and read `inflight_intents` (for `(agent_id, session_id)`) and `epoch_watermarks` (for `agent_id`). On `commit_post_response`, also pipeline the fenced `inflight_intents` delete returning `entry_id` right after `clock_timestamp()`: if `state is None` or `0` rows return, roll back and raise `DenialCode.EXECUTION_PERMIT_MISSING` before any signing or ledger write.
  2. **Round-Trip 1b (Unseen session `seq = 0` only — +1 RTT):** Reject `\x00` (plus empty/whitespace strings and values `> 256` UTF-8 bytes via `_engine.validate_identity_str`) in `agent_id`, `worker_instance_id`, and `session_id` before issuing SQL (`session_id` checks `\x00`). When RT1 finds no `session_state` row (having acquired no row locks), pipeline `SELECT pg_advisory_xact_lock(hashtextextended(length(%s)::TEXT || ':' || %s || ':' || %s, 0))` first (length-prefixed text encoding avoids PostgreSQL's prohibition on `chr(0)` in `TEXT` while remaining strictly injective), then re-read `session_state` **with `FOR UPDATE`**, refresh server `clock_timestamp()` strictly post-lock, and read `inflight_intents`, `epoch_watermarks`, `pruned_watermarks`, `session_tombstones` (`SELECT expires_at_utc ...` via `select_tombstone_expiry`, evaluating `expires_at_utc >= eff_now` against the post-lock clock in 0 extra RTTs), `unpersisted_handoff_heads`, and the latest `ledger_entries` row for `(agent_id, session_id)`. If RT1b finds an existing `session_state` row after acquiring the advisory lock, enforce expiry (`eff_now > state.expires_at_utc and not inflight_all`) and refresh `state.expires_at_utc`. For generated `sess-<unix_sec_10d>-<hex32>` IDs, include a `created_at_utc >= parsed_created_utc - 300` predicate so partitioned `ledger_entries` prunes older partitions; custom opaque `session_id`s lack an embedded timestamp and probe all active partitions.
  3. **Conditional JTI claim gate (only when claiming `approval_jti` or `pop_jti` — +1 RTT before signing):** Run `claim_jti` **before** `has_coi_conflict_pure` and `should_retry_taint_growth_pure` (matching SQLite precedence in `_engine.tx_commit_precall_reservation` and `docs/security/assurance-case.md` threat table). Apply a clock-skew expiry floor of `max(jti_exp + 60, eff_now + 60)`. Atomically upsert `(agent_id, kind, jti)` into `consumed_jtis`, updating only when the existing row has already expired (`expires_at_utc < eff_now`) and returning `jti`. On `1` row, proceed to sign `ALLOW`/`INTENT`/`OUTCOME`. On `0` rows, **do not roll back**—sign and commit a `DENY` ledger entry (`APPROVAL_REPLAYED` or `TOKEN_ROLLBACK_DETECTED`) plus any recovered `INDETERMINATE` entries. If a subsequent non-burning denial occurs (`CHINESE_WALL_CONFLICT` on `approval_jti`, or `> 2048`-byte `MANIFEST_CEILING_EXCEEDED` on `pop_jti`), release the uncommitted row-locked claim via `delete_jti` (+1 RTT on conflict); if `NeedRetryEvalError` is raised, transaction rollback releases it automatically.
  4. **Final Write Pipeline + `COMMIT`:** Run extracted pure helpers and JWS signing, then pipeline unconditional writes (`session_state` upsert, `ledger_entries` insert, pre-call `inflight_intents` insert, `unpersisted_handoff_heads` delete/upsert, and `epoch_watermarks` upsert **only when `bundle_epoch > max_be or revocation_epoch > max_re`** in Python so steady-state commits skip the query and index probe completely). Flush results, then issue `COMMIT` (2–3 RTTs inside `commit_*` for existing non-JTI sessions; +1 RTT unseen; +1 RTT JTI claim; +1 RTT if `delete_jti` releases on conflict; plus `coordinator.py`'s pre-eval `get_snapshot`, which takes 2 RTTs — Pipeline 1 followed by `select_tombstone` or `select_active_jtis`).
* **Transient conflict retries:** Bounded retry loop (`max_retries=3`, `base_delay_seconds=0.02`, `max_delay_seconds=0.25`, uniform full jitter) for contention SQLSTATEs `{"40001", "40P01"}` (`_CONTENTION_SQLSTATES`). Unique-constraint violations (`23505`) fail closed immediately without retrying because per-session row locks prevent valid duplicate writes and retrying masks broken invariants. `NeedRetryEvalError` and `KestDeniedError` bypass retries immediately.

### 5. Out-of-Band & Opportunistic Hot-State Pruning (`prune_expired`)

Inline `lazy_prune()` is excluded from hot PostgreSQL commit transactions, and there is no background `asyncio.Task` timer loop.

* **Explicit API & opportunistic trigger:** Expose `await store.prune_expired(batch_size: int = 500) -> PruneResult` (`sessions_pruned`, `tombstones_pruned`, `jtis_pruned`, `handoff_heads_pruned`, `has_more: bool`, where `has_more` is `True` iff any of the four table batches deleted `== batch_size` rows). By default, `opportunistic_prune_cooldown_seconds: float | None = 60.0` (validated finite `int | float >= 10.0`, rejecting `bool`/`NaN`/`inf`; `None` disables it when an external CronJob calls `prune_expired()`): after `COMMIT` returns on `commit_precall_reservation`, `commit_post_response`, or `commit_handoff_or_return` (never `append_entry`, `update_epoch_watermarks`, `get_snapshot`, or rolled-back transactions), if the `time.monotonic()` cooldown has elapsed and `_prune_inflight` is `False` on that store instance, **await one bounded `prune_expired()` transaction inline** (never via `asyncio.create_task`) inside a `try/except` that calls `telemetry.record_store_error("postgres")` without failing the already-committed call — except `DenialCode.EXECUTION_PERMIT_MISSING`, which is re-raised so runtime-tripwire violations fail loudly. Idle deployments emit no queries, preserving scale-to-zero on Lakebase and Neon.
* **Atomic `SKIP LOCKED` session pruning:** In one transaction, select up to `batch_size` expired `session_state` rows for `agent_id` having no matching `inflight_intents` rows using `FOR UPDATE SKIP LOCKED`, delete them returning their IDs, upsert `session_tombstones` using tiered TTLs (`now_utc + 2 * session_ttl_seconds` for generated IDs vs. `now_utc + custom_tombstone_ttl_seconds` for custom IDs, default `604_800`, sharing `_engine.compute_tombstone_expiry_pure` with SQLite and memory; `upsert_tombstone` preserves `sealed_at_utc` when `EXCLUDED.expires_at_utc < existing.expires_at_utc`), and advance `pruned_watermarks.max_pruned_created_utc` via `GREATEST(...)` only for generated IDs with **`parsed_created_utc <= now_utc`** (tracking `max_created_utc: int | None` so epoch-`0` generated IDs still advance; preventing future-skew watermark poisoning).
* **Bounded hot-table cleanup:** Delete up to `batch_size` expired rows per table in `consumed_jtis`, `unpersisted_handoff_heads`, and `session_tombstones` scoped to `(agent_id, expires_at_utc < now_utc)` using CTEs selecting candidates with `FOR UPDATE SKIP LOCKED` and deleting via `USING` (PostgreSQL has no `DELETE ... LIMIT`).
* **No dead cap parameters:** PostgreSQL omits SQLite's local-PVC row caps (`max_tombstone_rows`, `max_unpersisted_handoff_heads`), does not add a `max_jti_rows` parameter, and drops `OFFSET` probes from `PostgresCoalescedStore.__init__`. Capacity is managed through opportunistic/scheduled `prune_expired()`, `last_prune_at_utc` health reporting, `kest_postgres_pruned_rows_total`, and database storage alerts.

### 6. Driver, Pool Injection, Managed-PostgreSQL Matrix & Runtime Hygiene

* **Optional extra & exports:** Declare `postgres = ["psycopg[binary,pool]>=3.2"]` in `packages/kest-runtime/pyproject.toml` (and add `"psycopg[binary,pool]>=3.2"` to `kest-runtime[all]`) so self-contained wheels supply `libpq` across Ubuntu CI, macOS, Windows, and slim containers; delegate `postgres = ["kest-runtime[postgres]>=2.2.0,<3.0.0"]` in `packages/kest/pyproject.toml` and `packages/kest-devtools/pyproject.toml`. Export `PruneResult` eagerly (no `psycopg` dependency) and export `PostgresCoalescedStore` lazily via `__getattr__` so base installs stay free of `psycopg`.
* **Construction modes:**
  * **Primary IAM/OAuth seam (caller-injected pool):** `PostgresCoalescedStore(pool=my_async_pool, ...)` sets `owns_pool=False`. `await store.close()` leaves the caller's pool open. Applications running AWS RDS IAM SigV4 or Databricks Lakebase OAuth configure token refresh via `psycopg`'s native async `conninfo`/`configure` hooks.
  * **Convenience DSN constructor:** `PostgresCoalescedStore.from_conninfo(conninfo, *, schema="kest", min_size=0, max_size=10, max_lifetime=600.0, pool_timeout=5.0, pool_kwargs: dict[str, Any] | None = None, ...)` builds a lazy-opened `AsyncConnectionPool` with `kwargs={"prepare_threshold": None}`, `open=False`, `timeout=pool_timeout`, and `owns_pool=True` (`close()` closes it).
* **Managed-PostgreSQL compatibility matrix** (shared defaults across all targets: `prepare_threshold=None`, `min_size=0`, `max_lifetime=600.0`, `pool_timeout=5.0`, server-side `idle_in_transaction_session_timeout = '10s'`):

| Target | Pooler Mode | Auth / Scale-to-Zero Notes | External SIEM / CDC Path |
| :--- | :--- | :--- | :--- |
| AWS RDS / Aurora + RDS Proxy | Transaction mode | IAM SigV4 via injected pool; verify RDS Proxy pinning | WAL CDC / DMS / EventBridge export |
| Databricks Lakebase | Built-in pooler | OAuth hook via injected pool; scale-to-zero (`min_size=0`) | Lakebase Synced Tables |
| Supabase (Supavisor) | Transaction mode | Standard DSN or injected pool | Logical replication / log drain |
| Neon | PgBouncer transaction mode | Standard DSN or injected pool; scale-to-zero (`min_size=0`) | Logical replication CDC |
| OSS PostgreSQL `14+` + PgBouncer | Transaction mode | Standard DSN or injected pool | WAL CDC (Debezium / pgoutput) |

> **Cloud Run CPU freeze note:** If a container's CPU is throttled mid-transaction, the client cannot send `ROLLBACK`. Setting server-side `idle_in_transaction_session_timeout = '10s'` ensures PostgreSQL aborts stalled transactions and releases per-session row locks.

* **Runtime hygiene fixes:**
  * Wrap Kest-owned pool open/close, connection acquisition, queries, and `check_readiness()` in `internal_io_scope()` (`kest_runtime._internal_io.internal_io_scope`). Caller-injected pools that spawn background connections outside request `ContextVar` scope must wrap their own pool startup/token-refresh hooks in `internal_io_scope()` under `kest audit runtime` (matching `docs/security/assurance-case.md`).
  * Extract `scrub_store_error` into `packages/kest-runtime/src/kest_runtime/stores/_scrub.py` (re-exported as `scrub_tailer_error` in `stores/siem.py`) extending URL redaction to `(?:https?|postgres(?:ql)?)://` (userinfo, query strings, fragments), flattening newlines, redacting `authorization`, `bearer`/`basic`, and `(x-)?(api_key|access_token|token|secret|password|passfile|sslpassword|sslkey)` keys, and truncating at 512 chars. Both `PostgresCoalescedStore` and `coordinator.py` apply `scrub_store_error` before populating `KestDeniedError.detail`.
  * Set `backend_name` (`"sqlite"`, `"postgres"`, `"memory"`) on each concrete store class; replace hardcoded `store_name="sqlite"` in `coordinator.py` commit blocks with `store_backend` (`"session_state"` labels stay unchanged on read paths; custom external stores omitting `backend_name` fall back to `"unknown"`).
  * Skip redundant `await self.store.get_epoch_watermarks()` calls in `coordinator.py` (`execute_tool_call`, `commit_handoff_out`, `commit_handoff_in`) when `existing: SessionSnapshotData` is already loaded (keeping calls when `existing is None`, and removing the dead call from `commit_result_return`).
  * Align `configure_identity(self, agent_id: str, worker_instance_id: str | None = None, clock: Callable[[], int] | None = None) -> None` across SQLite and PostgreSQL, rejecting empty/whitespace/`> 256`-byte/`\x00` values (validating `worker_instance_id` even when `_explicit_worker_instance_id` is `True`) and cross-agent rebinding.
  * Match `SqliteCoalescedStore.health_status()`'s synchronous, non-blocking method contract (returning PostgreSQL-specific keys including `last_prune_at_utc` rather than SQLite's 14 disk/segment keys), and expose `async def check_readiness() -> bool` on both `PostgresCoalescedStore` and `SqliteCoalescedStore` (and `prune_expired()` on both for parity).
  * Emit `otel.py`-aligned `snake_case` metrics (with `kest.store_backend` as a span attribute): `kest_store_errors_total` (excluding `EXECUTION_PERMIT_MISSING` and `SESSION_LOCKED` in `coordinator._handle_store_denied`), `kest_lease_reclaimed_late_arrivals_total` (unit `"1"`, attribute `store=<backend_name>` across `"sqlite"`, `"postgres"`, `"memory"`, `"unknown"`), `kest_postgres_pool_wait_duration_ms` (histogram, unit `"ms"`, attribute `store="postgres"`), `kest_postgres_tx_retries_total` (unit `"1"`, attributes `store="postgres"` and `sqlstate` in `{"40001", "40P01"}`), and `kest_postgres_pruned_rows_total` (unit `"1"`, attributes `store="postgres"` and `table`).

### 7. CLI Verification (`kest verify` & `kest explain`) & Scoped Completeness

* **Two non-SQLite inputs** (no raw passwords on argv, no `module:callable` imports, no CSV `COPY`, no `pyarrow`):
  1. **Direct read-only PostgreSQL:** `--pg-dsn-env <ENV_VAR>` (validated against `\A[A-Za-z_][A-Za-z0-9_]*\Z`) with `--schema kest`, optional `--agent-id`, `--session-id`, `--since`, and `--until` (`BIGINT` Unix seconds, inclusive). `kest verify` also accepts repeatable `--witness-pg-dsn-env`, `--witness-schema` (defaulting to effective `--schema`), `--witness-agent-id`, and cross-mode `--witness-ledger` / `--witness-jsonl`. Runs inside one `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` transaction with `prepare_threshold=None`, streaming rows ordered by `(agent_id, session_id, seq, entry_id)`.
  2. **Standard-library JSONL exports:** `--jsonl <path>` (seekable regular files only; reject `stdin`/FIFOs with `DevtoolsUsageError`, exit code `2`) plus optional `--session-state-jsonl <path>` and `--agent-id`. `kest verify` also accepts `--unpersisted-heads-jsonl <path>` (rejected if passed without `--session-state-jsonl`) and repeatable `--witness-jsonl`, `--witness-agent-id`, and cross-mode `--witness-ledger` / `--witness-pg-dsn-env`. `kest explain` keeps `--session-id` required and omits `--witness-*`, `--unpersisted-heads-jsonl`, `--since`, and `--until`. Multi-file exports should be captured inside one `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; ... COMMIT;` `psql` session using `row_to_json` so active-head checks share one snapshot.
* **Rust-authoritative streaming & bidirectional cross-agent witness algorithm (no Rust kernel changes):**
  1. **Explicit witnesses first (`verify.verify_ledger_files` parity in O(handoff links) memory):** Stream any explicit witness inputs (`--witness-pg-dsn-env`, `--witness-jsonl`, `--witness-ledger`, `--witness-agent-id`), verifying each witness `(agent_id, session_id)` chain in Rust and recording any `witnessed_peer` claims emitted by witness rows into a bounded `(target_session_id, target_entry_id) -> [(peer_label, tip_hash)]` map. Reverse expectations are suppressed when `--since`/`--until` is active and scoped to `t_sid == session_id_filter` when `--session-id` is set.
  2. **Primary pass (`ORDER BY agent_id, session_id, seq, entry_id`):** Enforce non-decreasing `(agent_id, session_id, seq)` order on JSONL (failing closed on unsorted input; duplicate `seq` caught downstream). As each `(agent_id, session_id)` slice completes, run `check_row_column_consistency(..., require_agent_id=True)` (reusing `_is_strict_int` / `_values_equal_strict` and keeping `require_agent_id=False` default so SQLite stays unchanged). Invoke `kest_kernel.verify_ledger_chain(trust_bundle_json, session_jws, [], allow_archived_prefix=...)` **once** immediately on slices with no outbound `witnessed_peer` claims; defer slices containing `witnessed_peer` directly to Step 3 (avoiding double verification and premature `merkle_verified=false`). **Strictly after** Rust signature verification succeeds for each entry, validate `issuer_id`/`kid` consistency within each `agent_id` partition (`_check_issuer_kid_partition`, so forged JWS payloads cannot poison `partition_signers` before failing signature checks) and match any pending reverse witness→primary expectations (failing with `"primary ledger missing entry witnessed by peer ledger"` or tip mismatch if unmatched).
  3. **Targeted witness resolution (single Rust call per deferred session):** For deferred sessions, collect their referenced `(peer_session_id, peer_entry_id)` targets. In `--pg-dsn-env` mode, fetch matching witness rows in one batched `SELECT` using `idx_ledger_entries_session_entry` inside the same `REPEATABLE READ READ ONLY` transaction (specifying `--witness-agent-id` further narrows the probe). In `--jsonl` mode, run Pass 2 over the seekable `--jsonl` / `--witness-jsonl` files retaining only matching rows. Any unvisited co-resident `(cr_aid, cr_sid)` session (e.g., under `--agent-id` without `--witness-agent-id`, or under `--since`/`--until`) is fetched in full from PG or rescanned from JSONL, verified in Rust (`check_row_column_consistency` + `verify_ledger_chain` + `_check_issuer_kid_partition`), and only then added to `coresident_by_session`. Topologically order `deferred_sessions` over co-resident `(session_id, entry_id)` dependencies (falling back to original order on cyclic dependencies so tampered cycles fail closed) so multi-hop chains (`depth >= 2`, e.g., `A -> B -> C`) verify parent before child. Partition candidate witness rows by `(source_id, witness_source_label, witness_agent_id)` (preventing cross-DB `pg:<schema>:<agent_id>` collisions, and excluding the referencing session's co-resident `agent_id`), rewriting `"witness-<i>"` labels to `f"pg:{schema}:{agent_id}"` or `f"{jsonl_path}:{agent_id}"`. If two distinct witness partitions match the same `(session_id, entry_id)` with different `entry_sha256`, record an ambiguity failure in `witness_checks` (also enforced pre-Rust inside `verify_ledger_files` for cross-mode PG/JSONL witnesses). Invoke `kest_kernel.verify_ledger_chain` once per deferred session so all signature, Merkle, and forward/reverse witness checks run in Rust without buffering unreferenced historical entries.
  4. **Scoping rules:** Passing `--agent-id A` verifies only `agent_id = 'A'` (evaluating `A`'s outbound `witnessed_peer` claims against `--witness-*` / `--witness-agent-id` inputs; when both `--agent-id` and `--witness-agent-id` are supplied on a shared PG/JSONL source, co-resident witness agent partitions are verified in full during Step 1 under `source_id=0` so reverse checks run). Omitting `--agent-id` verifies all partitions and resolves co-resident bidirectional witnesses. `kest explain` accepts `--agent-id` (auto-selecting when a `--session-id` belongs to one `agent_id`, returning a usage error listing matching `agent_id` values when multiple exist).
* **Archived prefixes & scoped completeness:**
  * Honor `--allow-archived-prefix` on unsegmented PostgreSQL/JSONL streams (`verify.py` and `explain.py`). On PostgreSQL and JSONL, emit `segments_verified: 0` and `segment_chain_verified: null` (preserving SQLite's existing values); emit `archived_prefix_sessions: int` (`0` when none; on SQLite only when `first_generation > 1`) across SQLite, PostgreSQL, and JSONL.
  * Keep `explain`'s `causal_summary.session_state_complete: bool` unchanged: it reports whether that single session's live `session_state` row was unpruned for taint/CoI attribution (not database-wide completeness).
  * Emit `completeness_scope: "intra_session_only" | "active_heads_checked"` on `kest verify` JSON output (`"intra_session_only"` on SQLite, on `--jsonl` without `--session-state-jsonl`, and whenever `--since`/`--until` filters are active; `--agent-id` and `--session-id` keep `"active_heads_checked"` scoped to the matching agent/session when heads are provided). Under `"active_heads_checked"`, check each unpruned head in `session_state` and `unpersisted_handoff_heads` (`expires_at_utc >= server_now_utc` in live PG; `expires_at_utc >= max_seen_created_at_utc` in JSONL, or `>= 0` if ledger is empty)—failing closed if `next_seq < 0`, if `next_seq == 0` while verified ledger rows exist for `(agent_id, session_id)`, or if `root_hash` is `NULL`/empty when `min_seq == 0`—for matching verified ledger rows satisfying `max_seq + 1 == next_seq`, `last_entry_sha256 == tip_hash`, and `seq0_entry_sha256 == root_hash`—appending a failure on orphan heads, truncated tails, extra rows (`max_seq + 1 > next_seq`), hash mismatches, or the same `(agent_id, session_id)` appearing in both tables.
  * CLI help and docs state that checking unsigned mutable `session_state` catches accidental partial exports and active-session tail drops, whereas defending against privileged whole-session deletion or full-database rollback requires external immutable log shipping.

## Alternatives Considered

### Alternative 1: StatefulSet + `ReadWriteOnce` PVC + SQLite for Multi-Replica Agents/MCP

* **Pros:** Reuses `SqliteCoalescedStore` with no new backend code in a single file.
* **Cons:** Blocks horizontal autoscaling, rolling updates without volume-detachment stalls, serverless Cloud Run/ECS deployments, and cross-pod sharing of taint, Chinese Wall, and JTI replay state.
* **Reason for Rejection:** Violates stateless cloud deployment requirements; SQLite remains the backend for local dev, demos, CLI/desktop agents, and single-host runners.

### Alternative 2: Redis/Valkey + Separate 3-Operation `KestVerifier` Engine

* **Pros:** Low single-key latency and native TTL expiration.
* **Cons:** Splits authority across two non-transactional stores, preventing atomic `PreCallIntent` durability, cross-pod Chinese Wall enforcement, and crash-safe single-use `approval_jws` consumption without two-phase commit.
* **Reason for Rejection:** Cannot uphold Kest's atomic fail-closed invariants across concurrent pods.

### Alternative 3: Bundling Cross-Service MCP `Kest-Approval` / `Kest-Receipt` Wire Changes

* **Pros:** Delivers stateless MCP header forwarding alongside the PostgreSQL backend in one release.
* **Cons:** Couples database driver/pooler and CLI verification changes with Rust kernel JWS wire schema changes.
* **Reason for Rejection:** Widens blast radius and review scope; split into **v2.2 Spec 2**.

### Alternative 4: Kest-Managed Postgres Export, Archival, `DELETE`, or Runtime Partition DDL

* **Pros:** Centralizes retention and archival automation inside Kest.
* **Cons:** Requires DDL and `DELETE` privileges on `ledger_entries` for the runtime role and duplicates managed backup/retention tooling on RDS, Lakebase, Supabase, and Neon.
* **Reason for Rejection:** Conflicts with least-privilege runtime credentials; retention belongs to the database platform.

### Alternative 5: In-Process Multi-Pod Postgres SIEM Polling / `kest_siem_outbox`

* **Pros:** Mirrors the SQLite SIEM tailer API without platform CDC setup.
* **Cons:** Adds cross-pod leader election, breaks on Cloud Run CPU freezes, blocks Lakebase/Neon scale-to-zero, and adds extra hot-path writes (illustrative ~3× write amplification: hot state + `ledger_entries` + outbox insert + outbox ack/delete).
* **Reason for Rejection:** SIEM shipping is delegated to the database/platform layer (CDC / Synced Tables).

### Alternative 6: Parquet (`pyarrow`) Export Reading in `kest-devtools`

* **Pros:** Compact columnar archival storage.
* **Cons:** Adds a large native C++ dependency (`pyarrow`) and wheel-build overhead to `kest-devtools`.
* **Reason for Rejection:** Stdlib JSONL streams cleanly across all target PostgreSQL platforms without extra dependencies.

### Alternative 7: Optimistic Multi-Table `state_version` Compare-and-Swap

* **Pros:** Avoids holding `SELECT ... FOR UPDATE` during in-process signing.
* **Cons:** Pure `DENY` commits advance `next_seq`/`tip_hash` without incrementing `state_version`, permitting chain forks, and multi-table retries complicate contention handling.
* **Reason for Rejection:** Fails correctness on concurrent pure `DENY` commits.

### Alternative 8: Custom Multi-Provider IAM/OAuth Token-Refresh Callback API

* **Pros:** Offers a Kest-specific wrapper around RDS IAM SigV4 and Lakebase OAuth.
* **Cons:** Duplicates `psycopg` `AsyncConnectionPool` async hooks and drags cloud SDKs and auth failure modes into the security runtime.
* **Reason for Rejection:** Caller-injected `AsyncConnectionPool` already provides the native seam with no cloud SDKs in Kest.

### Alternative 9: `tx_id xid8` + `pg_snapshot_xmin(pg_current_snapshot())` Polling Cursor

* **Pros:** Familiar pattern in some PostgreSQL polling scripts.
* **Cons:** First-write XID order differs from commit order, `pg_snapshot_xmin` stalls globally on any open cluster transaction, `xid8` is cluster-local across restores, and CDC / Lakebase Synced Tables do not use it.
* **Reason for Rejection:** Unreliable ordering and global stall behavior.

### Alternative 10: Global `UNIQUE (session_id, seq)` and Single-Column `PRIMARY KEY (entry_id)`

* **Pros:** Enforces global uniqueness directly via PostgreSQL B-tree constraints.
* **Cons:** Prevents declarative `PARTITION BY RANGE (created_at_utc)` because PostgreSQL requires the partition key in every primary/unique constraint.
* **Reason for Rejection:** Blocks high-volume partitioning; per-session row locks and `kest verify` enforce uniqueness.

### Alternative 11: CSV `COPY` Exports and CLI `module:callable` Credential Callbacks

* **Pros:** Slightly smaller CSV payloads and arbitrary Python credential loaders from CLI flags.
* **Cons:** PostgreSQL CSV collapses `NULL` and `""` (breaking nullable `denial_code`/`trace_id` checks), and CLI `module:callable` imports introduce arbitrary code-execution risk.
* **Reason for Rejection:** Breaks JWS verification parity and widens the CLI threat surface.

### Alternative 12: Boolean `completeness_verified: true` for DB-Internal Checks

* **Pros:** Single pass/fail field for scripts.
* **Cons:** Overclaims what checking unsigned, TTL-pruned mutable `session_state` rows can prove (cannot detect privileged whole-session deletion or DB rollback).
* **Reason for Rejection:** Replaced with scoped `completeness_scope: "intra_session_only" | "active_heads_checked"`.

## Non-Functional Requirements

* **Security & Privacy:** No raw DSN passwords on CLI arguments (`--pg-dsn-env` only); `scrub_store_error` redacts `https?://`, `postgres(ql)://`, and libpq secret keys before populating `KestDeniedError.detail`; runtime DB role has `SELECT, INSERT` only on `ledger_entries` (`REVOKE UPDATE, DELETE, TRUNCATE`) and verifier role has `SELECT` only; `internal_io_scope()` wraps Kest-owned store/pool I/O; `agent_id`, `worker_instance_id`, and `trace_id` are documented as unsigned operational metadata outside `LedgerEntryClaims`.
* **Performance & Latency:** Existing non-JTI `commit_*` executes in 2–3 RTTs via `conn.pipeline()` (+1 RTT unseen `seq = 0`, +1 RTT JTI claim, +1 pre-eval `get_snapshot` RTT in `coordinator.py`); steady-state commits skip `epoch_watermarks` writes entirely; no `asyncio.to_thread` wrapping; no inline `lazy_prune()` or unbounded `SELECT COUNT(*)`; streaming `kest verify` avoids buffering unreferenced historical entries in RAM.
* **Rollout & Compatibility:** Opt-in via `kest-runtime[postgres]`, `kest[postgres]`, or `kest-devtools[postgres]`; base installs require no `psycopg`. `SqliteCoalescedStore` and existing SQLite CLI paths stay backward compatible. `crates/kest-kernel`, `crates/kest-py`, `DenialCode`, and JWS `schema_version: "2.0"` stay unchanged. `kest_schema_version` prevents mismatched pods from starting via `initialize()`.

## Risks & Mitigations

| Risk / Limit | Mitigation & Monitoring |
| :--- | :--- |
| **Single PostgreSQL SPOF & failover (RPO/RTO)** | Rely on managed HA/multi-AZ failover (RDS, Lakebase, Supabase, Neon); `initialize()` and read ops fail closed with `SESSION_STORE_UNAVAILABLE`, and write/prune ops fail closed with `LEDGER_WRITE_FAILED`. |
| **Pod-vs-DB clock skew (`±60s` bound)** | PostgreSQL `clock_timestamp()` anchors store TTL/lease/JTI checks, while pods require NTP sync within `±60s` for `bundle.evaluate()` and `new_session()`. |
| **Reclaimed-lease post-expiry lock-flip & prune edge cases** | Late response after `INDETERMINATE` drops without reopening the session (`EXECUTION_PERMIT_MISSING` on direct `commit_post_response` or `coordinator.py:741-744` missing-row path; `SESSION_LOCKED` on expired/tombstoned pre-eval `get_snapshot`; neither increments `kest_store_errors_total`). Already-committed worst-case taints/CoI locks remain; monitor `kest_lease_reclaimed_late_arrivals_total`. |
| **Caller-injected pool `ContextVar` boundary** | `internal_io_scope()` does not cross into background tasks spawned by caller-injected pools; document wrapping pool startup/refresh hooks under `kest audit runtime`. |
| **Hot-table bloat & stale pruning** | Default opportunistic post-commit pruning (`60s` cooldown) + `last_prune_at_utc` in `health_status()` + `kest_postgres_pruned_rows_total`; tune PostgreSQL autovacuum on high-churn tables. |
| **Shared-role vs. DB-role isolation & unsigned `agent_id`** | Single-role deployments rely on application `WHERE agent_id = %s`. Untrusted agents require separate schemas/DBs or separate DB roles with `current_user`-bound RLS. `kest verify` checks `issuer_id`/`kid` consistency per `agent_id` partition to detect export tampering. |
| **Duplicate `entry_id` across partitions / sessions** | Ordering by `(agent_id, session_id, seq)` catches duplicate `entry_id` and `seq` within each `(agent_id, session_id)` chain across partitions. Cross-session collisions rely on 96-bit `ent-<24_hex>` randomness and cannot splice another session's chain because signed JWS claims bind `session_id`, `seq`, and `parent_hashes`. |
| **Custom opaque `session_id` partition fan-out** | Unseen custom IDs lack embedded timestamps and probe all active partitions on RT1b / cold-miss `EXISTS`; prefer `KestRuntime.new_session()` generated IDs and archive old partitions. |
| **Hot-session contention & retry exhaustion** | `max_retries=3` with jittered backoff; monitor `kest_postgres_tx_retries_total` by `sqlstate` and `kest_postgres_pool_wait_duration_ms`. |
| **RDS Proxy transaction-mode pinning** | Verify `pg_advisory_xact_lock` and `set_config(..., true)` behavior on staging RDS Proxy (CI covers OSS PgBouncer transaction mode only). |
| **Multi-replica opportunistic prune overlap** | `FOR UPDATE SKIP LOCKED` prevents double-pruning deadlocks; cooldown jitter minimizes redundant wakeups. |

## References & Future Work

### Additional Resources

* [`docs/designs/v2.2-stateless-deployments-and-mcp-verifier.md`](./v2.2-stateless-deployments-and-mcp-verifier.md) — Umbrella HLD linking Spec 1 and future Spec 2.
* [`docs/designs/v2.2-postgres-store-concepts-brief.md`](./v2.2-postgres-store-concepts-brief.md) — Concepts brief for Spec 1.
* [`docs/designs/sqlite-ledger-lifecycle.md`](./sqlite-ledger-lifecycle.md) — `v2.1` SQLite single-host ledger lifecycle specification.
* [`crates/kest-kernel/src/types.rs`](../../crates/kest-kernel/src/types.rs) — Closed `DenialCode` (30 variants at `v2.2.0`; 33 in `v2.3` Spec 2) and `LedgerEntryClaims`.
* [`crates/kest-kernel/src/ledger.rs`](../../crates/kest-kernel/src/ledger.rs) — `verify_ledger_chain_with_options`.
* [`packages/kest-runtime/src/kest_runtime/stores/postgres_store.py`](../../packages/kest-runtime/src/kest_runtime/stores/postgres_store.py) — Async `PostgresCoalescedStore` implementation.
* [`packages/kest-runtime/src/kest_runtime/stores/_postgres_schema.py`](../../packages/kest-runtime/src/kest_runtime/stores/_postgres_schema.py) — `POSTGRES_SCHEMA_VERSION`, `validate_pg_schema_name`, and `render_postgres_schema_sql`.
* [`packages/kest-runtime/src/kest_runtime/stores/_scrub.py`](../../packages/kest-runtime/src/kest_runtime/stores/_scrub.py) — Shared `scrub_store_error`.
* [`packages/kest-runtime/src/kest_runtime/stores/_engine.py`](../../packages/kest-runtime/src/kest_runtime/stores/_engine.py) — Shared pure helpers and `TxBackend` lease fencing.
* [`packages/kest-devtools/src/kest_devtools/verify.py`](../../packages/kest-devtools/src/kest_devtools/verify.py), [`explain.py`](../../packages/kest-devtools/src/kest_devtools/explain.py), and [`cli.py`](../../packages/kest-devtools/src/kest_devtools/cli.py) — CLI `db schema`, PostgreSQL/JSONL verification, and causal explanation.
* [`tests/bdd/test_uj_pg_v22.py`](../../tests/bdd/test_uj_pg_v22.py) — Outside-In PostgreSQL BDD suite (`UJ-PG-01`..`UJ-PG-06`).

### Future Improvements

* **v2.3 Spec 2 (Stateless MCP & Cross-Service MCP Wire Protocol):** Implemented in [`v2.3-stateless-mcp-wire-protocol.md`](./v2.3-stateless-mcp-wire-protocol.md) — adds `Kest-Approval` forwarding (`target_aud`), compact signed `Kest-Receipt` return metadata, length-prefixed `mcp:` session isolation, and zero-DB Option A `StatelessMcpVerifier` for read-only, non-egressing MCP servers.

## Detailed Implementation Plan

### Incremental Delivery Phases & Checkpoints

Each phase leaves the workspace buildable and passing checks before the next begins:

* **Phase 1 — Packaging, Shared Utilities & Pure State-Machine Refactor (Files 1–12):** Dependency extras + `uv.lock`, `_scrub.py` / `siem.py`, `_postgres_schema.py`, `PruneResult` / `backend_name`, pure `_engine.py` helpers, `delete_inflight` row-count parity in `sqlite_store.py` / `memory.py`, and `packages/kest-runtime/moon.yml` env inputs. *Checkpoint:* `proto run moon -- run kest-monorepo:uv-lock-check kest-runtime:test kest-monorepo:bdd-m1 kest-monorepo:bdd-m2` passes (all 27 Milestone-1 and 5 Milestone-2 BDD scenarios).
* **Phase 2 — `PostgresCoalescedStore`, Runtime Hygiene, Exports & Store Tests (Files 13–22):** Async store, eager `PruneResult` + lazy `PostgresCoalescedStore` exports across the three `__init__.py` modules, `otel.py` / `coordinator.py` / `runtime.py` updates, offline fake-pipeline unit tests, live PostgreSQL + PgBouncer tests, and `test_kest_meta.py`. *Checkpoint:* `proto run moon -- run kest-runtime:test kest-runtime:lint kest-runtime:format kest-runtime:typecheck kest:test kest:lint kest:format kest:typecheck` and `proto run uv -- run --no-sync pytest packages/kest-runtime/tests --cov=kest_runtime --cov-report=term-missing --cov-fail-under=85` pass locally without Docker. With `KEST_TEST_PG_ADMIN_DSN`, `KEST_TEST_PG_DSN`, `KEST_TEST_PG_VERIFIER_DSN`, and `KEST_CI_REQUIRE_PG=1`, live tests pass against PostgreSQL + PgBouncer (`pool_mode = transaction`) with zero skipped PostgreSQL tests, and `kest audit runtime packages/kest-runtime/tests/test_postgres_store.py` passes.
* **Phase 3 — DevTools CLI & Verification (Files 23–28):** `packages/kest-devtools/moon.yml` env inputs, `kest db schema`, live read-only PostgreSQL and seekable JSONL `kest verify` / `kest explain`, and CLI/verification test suites. *Checkpoint:* `proto run moon -- run kest-devtools:test kest-devtools:lint kest-devtools:format kest-devtools:typecheck` passes (offline and with `KEST_TEST_PG_ADMIN_DSN`, `KEST_TEST_PG_DSN`, `KEST_TEST_PG_VERIFIER_DSN`, and `KEST_CI_REQUIRE_PG=1` with zero skipped PostgreSQL tests).
* **Phase 4 — CI Matrix & Coverage Wiring (File 29):** Attach `postgres:17-alpine` to `python-sdk-and-bdd`, add `postgres-compat-matrix` (`postgres:14-alpine` and `postgres:17-alpine` + PgBouncer `pool_mode = transaction`), and add `test -f dist/guides/postgres-deployments/index.html` to the `website` job. *Checkpoint:* CI passes with zero skipped PostgreSQL tests (`KEST_CI_REQUIRE_PG=1`).
* **Phase 5 — Architecture Docs, Governance, Website & Skills (Files 30–44):** Update design/governance docs, README/ROADMAP, Starlight guide/sidebar/references, and bundled/repo skills. *Checkpoint:* `bun install --frozen-lockfile`, `bun run typecheck`, `bun run build`, `bun run verify:links`, and `test -f dist/guides/postgres-deployments/index.html` inside `website/`, plus `proto run moon -- run kest-devtools:validate-skills kest-monorepo:verify-release-docs-and-examples kest-monorepo:security-audit`, pass.

### Target Files to Create/Modify

#### 1. `packages/kest-runtime/pyproject.toml` (Modify)

* **Type / Scope:** Package configuration.
* **Proposed Changes:** Add optional extra `postgres = ["psycopg[binary,pool]>=3.2"]` and include `"psycopg[binary,pool]>=3.2"` in `kest-runtime[all]`. Self-contained `psycopg-binary` wheels supply `libpq` across Ubuntu CI, macOS, Windows, and slim containers without OS `libpq5` packages.

#### 2. `packages/kest/pyproject.toml` (Modify)

* **Type / Scope:** Meta-package configuration.
* **Proposed Changes:** Add `postgres = ["kest-runtime[postgres]>=2.2.0,<3.0.0"]`. `kest[all]` already delegates to `kest-runtime[all]` and therefore includes the extra.

#### 3. `packages/kest-devtools/pyproject.toml` (Modify)

* **Type / Scope:** Package configuration.
* **Proposed Changes:** Add `postgres = ["kest-runtime[postgres]>=2.2.0,<3.0.0"]` for live `--pg-dsn-env` verification; JSONL verification uses stdlib only.

#### 4. `uv.lock` (Modify)

* **Type / Scope:** Workspace lockfile.
* **Proposed Changes:** Regenerate via `proto run uv -- lock` after editing the three `pyproject.toml` files so `kest-monorepo:uv-lock-check` and `kest-monorepo:security-audit` verify `psycopg`, `psycopg-binary`, and `psycopg-pool` wheel hashes.

#### 5. `packages/kest-runtime/src/kest_runtime/stores/_scrub.py` (Create)

* **Type / Scope:** Shared credential-scrubbing utility.
* **Proposed Changes:** Move URL/header/token scrubbing out of `stores/siem.py` as `scrub_store_error(message: str) -> str`. Extend URL matching from `https?://` to `(?:https?|postgres(?:ql)?)://` (redacting userinfo, query strings, and fragments). Keep `password` (already matched by `_SECRET_KV_RE` at `siem.py:42-46`) and add libpq keys `passfile`, `sslpassword`, and `sslkey`.

#### 6. `packages/kest-runtime/src/kest_runtime/stores/siem.py` (Modify)

* **Type / Scope:** SIEM tailer module.
* **Proposed Changes:** Import and re-export `scrub_store_error` from `stores/_scrub.py` as `scrub_tailer_error` (preserving backward compatibility without pulling `httpx` into `coordinator.py`).

#### 7. `packages/kest-runtime/src/kest_runtime/stores/_postgres_schema.py` (Create)

* **Type / Scope:** Shared PostgreSQL schema constants, validator, and DDL generator.
* **Proposed Changes:**
  * Define `POSTGRES_SCHEMA_VERSION = 1`.
  * Define `validate_pg_schema_name(schema: str) -> str`: validates `\A[a-z_][a-z0-9_]{0,62}\Z`, raising `ValueError` on mismatch (`cli.py` catches `ValueError` and raises `DevtoolsUsageError`, exit code `2`).
  * Define `render_postgres_schema_sql(schema: str = "kest", *, partitioned: bool = False) -> str`, prepending `CREATE SCHEMA IF NOT EXISTS {schema};` and emitting all 9 tables with exact column types, nullability, defaults, `CHECK` constraints, primary keys, and all 8 secondary index names:
    1. `kest_schema_version`: `singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1)`, `schema_version INTEGER NOT NULL CHECK (schema_version >= 1)`, `applied_at_utc BIGINT NOT NULL CHECK (applied_at_utc >= 0)`; seeded via `INSERT INTO {schema}.kest_schema_version (singleton_id, schema_version, applied_at_utc) VALUES (1, 1, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT) ON CONFLICT (singleton_id) DO NOTHING;`.
    2. `session_state`: `agent_id TEXT NOT NULL`, `session_id TEXT NOT NULL`, `schema_version TEXT NOT NULL`, `state_version BIGINT NOT NULL CHECK (state_version >= 0)`, `next_seq BIGINT NOT NULL CHECK (next_seq >= 0)`, `tip_hash TEXT NOT NULL`, `pinned_manifest_digest TEXT NOT NULL`, `pinned_policy_digest TEXT NOT NULL`, `pinned_bundle_epoch BIGINT NOT NULL CHECK (pinned_bundle_epoch >= 0)`, `scope_taints_json TEXT NOT NULL`, `scope_parents_json TEXT NOT NULL`, `scope_limits_json TEXT NOT NULL`, `coi_locks_json TEXT NOT NULL`, `observed_zones_json TEXT NOT NULL`, `is_locked BOOLEAN NOT NULL DEFAULT FALSE`, `quarantined_returns BIGINT NOT NULL DEFAULT 0 CHECK (quarantined_returns >= 0)`, `quarantined_return_bytes BIGINT NOT NULL DEFAULT 0 CHECK (quarantined_return_bytes >= 0)`, `expires_at_utc BIGINT NOT NULL`, `root_hash TEXT` (nullable), `PRIMARY KEY (agent_id, session_id)`; index `idx_session_state_agent_expires (agent_id, expires_at_utc)`.
    3. `unpersisted_handoff_heads`: `agent_id TEXT NOT NULL`, `session_id TEXT NOT NULL`, `root_hash TEXT NOT NULL`, `next_seq BIGINT NOT NULL CHECK (next_seq >= 0)`, `tip_hash TEXT NOT NULL`, `expires_at_utc BIGINT NOT NULL`, `PRIMARY KEY (agent_id, session_id)`; index `idx_unpersisted_handoff_agent_expires (agent_id, expires_at_utc)`. No `only_handoff_denies` column.
    4. `consumed_jtis`: `agent_id TEXT NOT NULL`, `kind TEXT NOT NULL CHECK (kind IN ('pop', 'approval'))`, `jti TEXT NOT NULL`, `session_id TEXT NOT NULL`, `expires_at_utc BIGINT NOT NULL`, `PRIMARY KEY (agent_id, kind, jti)`; indexes `idx_consumed_jtis_agent_session_expires (agent_id, session_id, expires_at_utc)` and `idx_consumed_jtis_agent_expires (agent_id, expires_at_utc)`.
    5. `epoch_watermarks`: `agent_id TEXT PRIMARY KEY`, `max_bundle_epoch BIGINT NOT NULL DEFAULT 0 CHECK (max_bundle_epoch >= 0)`, `max_revocation_epoch BIGINT NOT NULL DEFAULT 0 CHECK (max_revocation_epoch >= 0)`, `updated_at_utc BIGINT NOT NULL DEFAULT 0 CHECK (updated_at_utc >= 0)`.
    6. `pruned_watermarks`: `agent_id TEXT PRIMARY KEY`, `max_pruned_created_utc BIGINT NOT NULL DEFAULT 0 CHECK (max_pruned_created_utc >= 0)`, `updated_at_utc BIGINT NOT NULL DEFAULT 0 CHECK (updated_at_utc >= 0)`.
    7. `inflight_intents`: `agent_id TEXT NOT NULL`, `entry_id TEXT NOT NULL`, `session_id TEXT NOT NULL`, `scope_id TEXT NOT NULL`, `worker_instance_id TEXT NOT NULL`, `lease_expires_at_utc BIGINT NOT NULL`, `tool_id TEXT NOT NULL`, `payload_sha256 TEXT NOT NULL`, `worst_taints_json TEXT NOT NULL`, `worst_zones_json TEXT NOT NULL`, `created_at_utc BIGINT NOT NULL`, `PRIMARY KEY (agent_id, entry_id)`; index `idx_inflight_intents_agent_session (agent_id, session_id)`.
    8. `session_tombstones`: `agent_id TEXT NOT NULL`, `session_id TEXT NOT NULL`, `sealed_at_utc BIGINT NOT NULL`, `expires_at_utc BIGINT NOT NULL`, `PRIMARY KEY (agent_id, session_id)`; index `idx_session_tombstones_agent_expires (agent_id, expires_at_utc)`.
    9. `ledger_entries`: `created_at_utc BIGINT NOT NULL`, `entry_id TEXT NOT NULL`, `agent_id TEXT NOT NULL`, `worker_instance_id TEXT NOT NULL`, `session_id TEXT NOT NULL`, `seq BIGINT NOT NULL CHECK (seq >= 0)`, `parent_hashes_json TEXT NOT NULL`, `event_kind TEXT NOT NULL`, `denial_code TEXT` (nullable), `entry_sha256 TEXT NOT NULL`, `jws_compact TEXT NOT NULL`, `trace_id TEXT` (nullable), `PRIMARY KEY (created_at_utc, entry_id)`; non-unique indexes `idx_ledger_entries_agent_session_seq (agent_id, session_id, seq)` and `idx_ledger_entries_session_entry (session_id, entry_id)`. No `tx_id xid8` column.
  * When `partitioned=True`, emit `CREATE TABLE IF NOT EXISTS {schema}.ledger_entries (...) PARTITION BY RANGE (created_at_utc);`, `CREATE TABLE IF NOT EXISTS {schema}.ledger_entries_default PARTITION OF {schema}.ledger_entries DEFAULT;` (preventing `no partition of relation found for row` on immediate inserts), and a `--` SQL comment showing a monthly range partition example.
  * Emit 3-role grants (`REVOKE UPDATE, DELETE, TRUNCATE ON {schema}.ledger_entries` for runtime role; `SELECT`-only for verifier role), an `agent_id = current_user` RLS template (8 `agent_id`-keyed tables; 9 DDL tables total, excluding `kest_schema_version`; no 10th table), and 8 companion `kest_verifier_select_<table>` policies (`FOR SELECT TO kest_verifier_role USING (true)`) inside `--` SQL comments so piping `kest db schema --backend postgres | psql` executes without placeholder syntax errors and managed PostgreSQL verifier roles without `BYPASSRLS` can read all rows.

#### 8. `packages/kest-runtime/src/kest_runtime/stores/base.py` (Modify)

* **Type / Scope:** Store protocol and shared result types.
* **Proposed Changes:** Define `@dataclass(frozen=True) class PruneResult` with fields `sessions_pruned: int`, `tombstones_pruned: int`, `jtis_pruned: int`, `handoff_heads_pruned: int`, and `has_more: bool`, and include `"PruneResult"` in `__all__`. Document `backend_name: str` (`"sqlite"`, `"postgres"`, or `"memory"` on concrete stores, with `"unknown"` as the coordinator fallback for custom external `SessionStateStore` implementations that omit `backend_name`).

#### 9. `packages/kest-runtime/src/kest_runtime/stores/_engine.py` (Modify)

* **Type / Scope:** Shared runtime store state machine.
* **Proposed Changes:**
  * Leave existing pure helpers (`_apply_state_mutations`, `_collect_lineage_taints`, `_inflight_conflict_zone`, `_sign_entry_jws` at lines `286, 602, 622, 642`) intact.
  * Extract pure counterparts for the four `TxBackend`-coupled operations (no DB calls):
    * `check_unseen_session_admission_pure(session_id: str, now_utc: int, *, is_tombstoned: bool, max_pruned_created_utc: int, session_ttl_seconds: int, allow_unseen_handoff: bool, entry_id: str, trace_id: str) -> None`
    * `hydrate_new_stored_session_pure(snapshot: SessionSnapshotData, *, session_ttl_seconds: int, now_utc: int, unpersisted_head: tuple[str, int, str] | None, ledger_head: tuple[int, str | None], only_handoff_denies: bool, root_hash: str | None, entry_id: str, trace_id: str) -> tuple[StoredSessionState, tuple[str, int, str] | None, tuple[int, str | None]]` (preserving the 3-tuple required by `tx_commit_handoff_or_return` at `_engine.py:1274, 1305`)
    * `plan_expired_lease_recovery_pure(state: StoredSessionState, inflight_all: list[InflightIntentRecord], entry_signer: EntrySigner, *, now_utc: int, zone_to_coi: dict[str, str]) -> tuple[list[InflightIntentRecord], list[str], list[LedgerRecord]]` (mutating `state` in place and returning `(active_inflight, expired_entry_ids_to_delete, indeterminate_records)`)
    * `check_optional_row_cap_pure(current_count: int, max_rows: int | None, *, entry_id: str, trace_id: str, detail: str) -> None` (no-op when `max_rows is None` on PostgreSQL)
  * Update `TxBackend.delete_inflight(self, entry_id: str) -> int` (line `510` ignores the return value during lease recovery).
  * Update `tx_commit_post_response` (`_engine.py:1106-1110`): whenever `state is None` or `backend.delete_inflight(intent_entry_id) == 0`, raise `KestDeniedError(DenialCode.EXECUTION_PERMIT_MISSING, outcome_entry_id, trace_id, "inflight intent lease expired and reclaimed as INDETERMINATE")` with no extra ledger row.

#### 10. `packages/kest-runtime/src/kest_runtime/stores/sqlite_store.py` (Modify)

* **Type / Scope:** Existing SQLite store backend.
* **Proposed Changes:** Set `backend_name = "sqlite"` on `SqliteCoalescedStore`. Return `max(0, int(cur.rowcount))` from `_SqliteTxBackend.delete_inflight(self, entry_id: str) -> int`.

#### 11. `packages/kest-runtime/src/kest_runtime/stores/memory.py` (Modify)

* **Type / Scope:** In-memory test store backend.
* **Proposed Changes:** Set `backend_name = "memory"` on `InMemoryCoalescedStore`. Return `1 if deleted else 0` (`int`) from `_MemoryTxBackend.delete_inflight(self, entry_id: str) -> int`.

#### 12. `packages/kest-runtime/moon.yml` (Modify)

* **Type / Scope:** Moon task configuration.
* **Proposed Changes:** Append `'$KEST_TEST_PG_DSN'`, `'$KEST_TEST_PG_ADMIN_DSN'`, `'$KEST_TEST_PG_VERIFIER_DSN'`, and `'$KEST_CI_REQUIRE_PG'` to `tasks.test.inputs` so cache keys track PostgreSQL test configuration.

#### 13. `packages/kest-runtime/src/kest_runtime/stores/postgres_store.py` (Create)

* **Type / Scope:** Async PostgreSQL store backend.
* **Proposed Changes:** Implement `PostgresCoalescedStore` (`backend_name = "postgres"`) satisfying `SessionStateStore` and `LineageStore` (`stores/base.py:204-298`) using `psycopg` async APIs, `async with conn.transaction():`, `async with conn.pipeline():`, `_postgres_schema.py`, `_scrub.py`, and pure helpers from `_engine.py`:
  * **Constructor (`__init__`):** Typed parameters `pool: AsyncConnectionPool[Any]`, `schema: str = "kest"`, `agent_id: str | None = None`, `worker_instance_id: str | None = None` (defaults internally to `"kest-worker"`; explicit value is never overwritten by `configure_identity`), `session_ttl_seconds: int = 86_400`, `lease_ttl_seconds: int = 30`, `custom_tombstone_ttl_seconds: int = 604_800`, `lock_timeout_ms: int = 2000`, `statement_timeout_ms: int = 5000`, `max_retries: int = 3`, `base_delay_seconds: float = 0.02`, `max_delay_seconds: float = 0.25`, `opportunistic_prune_cooldown_seconds: int | float | None = 60.0`, `clock_override: Callable[[], int] | None = None` (explicit value is never overwritten by `configure_identity`), `telemetry: KestTelemetry | None = None`, and `owns_pool: bool = False`. Omits SQLite-only row caps (`max_tombstone_rows`, `max_unpersisted_handoff_heads`) and does not add `max_jti_rows`.
  * **Validation (`ValueError`):** Validate `schema` via `validate_pg_schema_name`. Reject `\x00` in `agent_id`, `worker_instance_id`, and `session_id`. Require positive `int` (`not isinstance(v, bool) and isinstance(v, int) and v > 0`) for `session_ttl_seconds`, `lease_ttl_seconds`, `custom_tombstone_ttl_seconds`, `lock_timeout_ms`, `statement_timeout_ms`, and `prune_expired(batch_size=...)`. Require `not isinstance(max_retries, bool) and isinstance(max_retries, int) and max_retries >= 0`. Require `opportunistic_prune_cooldown_seconds` to be `None` or a finite `int | float` `>= 10.0` (rejecting `bool`/`NaN`/`inf`). Note that `KestRuntime.__init__` does not forward `telemetry` to stores; callers pass `telemetry=tel` directly to `PostgresCoalescedStore` when pool, retry, and prune metrics are needed.
  * **DSN factory (`from_conninfo`):** `@classmethod def from_conninfo(cls, conninfo: str, *, schema: str = "kest", min_size: int = 0, max_size: int = 10, max_lifetime: float = 600.0, pool_timeout: float = 5.0, pool_kwargs: dict[str, Any] | None = None, agent_id: str | None = None, worker_instance_id: str | None = None, session_ttl_seconds: int = 86_400, lease_ttl_seconds: int = 30, custom_tombstone_ttl_seconds: int = 604_800, lock_timeout_ms: int = 2000, statement_timeout_ms: int = 5000, max_retries: int = 3, base_delay_seconds: float = 0.02, max_delay_seconds: float = 0.25, opportunistic_prune_cooldown_seconds: int | float | None = 60.0, clock_override: Callable[[], int] | None = None, telemetry: KestTelemetry | None = None) -> PostgresCoalescedStore`. Copies `merged = dict(pool_kwargs or {})`, strips conflicting top-level keys (`"conninfo"`, `"open"`, `"timeout"`, `"min_size"`, `"max_size"`, `"max_lifetime"`) raising `ValueError` if supplied, validates `pool_kwargs["kwargs"]` is a `Mapping` or `None`, merges nested kwargs via `inner_kw = {"prepare_threshold": None, **dict(raw_inner)}; inner_kw["prepare_threshold"] = None`, and passes `open=False`, `timeout=pool_timeout`, and `owns_pool=True`. Caller-injected pools also have `conn.prepare_threshold = None` coerced on acquire in `_acquire_connection()`.
  * **Lifecycle & health:**
    * `def configure_identity(self, agent_id: str, worker_instance_id: str | None = None, clock: Callable[[], int] | None = None) -> None` (rejects empty `agent_id`, `\x00`, or cross-agent rebinding; preserves explicit constructor `worker_instance_id` / `clock_override`).
  * `async def initialize(self) -> None`: idempotent when already initialized; opens owned pools explicitly via `await self._pool.open(wait=True)`; succeeds when `agent_id is None` (verifying `server_version_num >= 140000` and `kest_schema_version.schema_version == 1`; setting `_closing = True` and closing an owned pool on startup failure, marking `_closed = True` only if close succeeds). Every per-agent method (`get_snapshot`, `get_epoch_watermarks`, `commit_*`, `update_epoch_watermarks`, `append_entry`, `read_session_entries`, `prune_expired`) requires `self._initialized and not self._closing and not self._closed and self._agent_id is not None`, failing closed with `DenialCode.SESSION_STORE_UNAVAILABLE`.
  * `async def close(self, timeout_seconds: float = 10.0) -> None`: sets `_closing = True`, closes an owned pool inside `asyncio.wait_for(..., timeout=max(0.0, timeout_seconds))`, and sets `_closed = True` only after pool close succeeds (so timed-out closes remain retryable).
    * `def health_status(self) -> dict[str, Any]`: returns keys `backend`, `initialized`, `closed`, `owns_pool`, `schema`, `agent_id`, `last_prune_at_utc` (initially `None`; internal `_last_prune_monotonic: float | None = None`), `last_error`, and `pool_stats` (`dict(self._pool.get_stats())` when provided by the pool, else `{}`).
    * `async def check_readiness(self) -> bool`: executes `SELECT schema_version FROM {schema}.kest_schema_version WHERE singleton_id = 1` under `internal_io_scope()` with `statement_timeout`, returning `True` iff `schema_version == 1`, re-raising `KestDeniedError`, and catching other `Exception`s (including IAM/OAuth hook errors) to set scrubbed `last_error` and return `False`.
  * **Transaction protocol & pipelining:**
    * Inside `conn.pipeline()` in RT1 and `prune_expired()`, run `SELECT set_config('lock_timeout', %s, true), set_config('statement_timeout', %s, true)` with `f"{ms}ms"`, and evaluate `SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT` **strictly after** acquiring `select_session_for_update` (RT1) or `pg_advisory_xact_lock` + `select_session_for_update` (RT1b) so `created_at_utc` stays monotonic across contended `seq` values and partitions.
    * In RT1b, run `SELECT pg_advisory_xact_lock(hashtextextended(length(%s)::TEXT || ':' || %s || ':' || %s, 0))` before re-reading `session_state FOR UPDATE`, refreshing `clock_timestamp()`, and adding `created_at_utc >= parsed_created_utc - 300` for generated IDs.
    * In `commit_post_response` RT1, if `state is None` or `DELETE ... FROM inflight_intents ... RETURNING entry_id` returns `0` rows, roll back and raise `KestDeniedError(DenialCode.EXECUTION_PERMIT_MISSING, outcome_entry_id, trace_id, "inflight intent lease expired and reclaimed as INDETERMINATE")` with no extra ledger row. Keep every remaining peer `inflight_intents` row (`r.entry_id != intent_entry_id`) in the post-response Chinese Wall check regardless of `lease_expires_at_utc`.
    * In the conditional JTI claim gate, commit a signed `DENY` entry (`APPROVAL_REPLAYED` / `TOKEN_ROLLBACK_DETECTED`) on `0` rows returned; skip `epoch_watermarks` upserts when epochs have not advanced; implement §3 cold-miss `unpersisted_handoff_heads` fallback.
  * **Lineage methods:** `async def append_entry(self, record: LedgerRecord) -> None` populates unsigned `agent_id = self._agent_id` and `worker_instance_id = self._worker_instance_id`. `async def read_session_entries(self, session_id: str, limit: int | None = None) -> list[LedgerRecord]` queries `ORDER BY seq ASC` and returns `[]` when `limit is not None and limit <= 0`.
  * **Pruning, retries, scrubbing & `internal_io_scope()`:**
    * `async def prune_expired(self, batch_size: int = 500) -> PruneResult` applies `parsed_created_utc <= now_utc` before advancing `pruned_watermarks`, uses tiered tombstone TTLs and `FOR UPDATE SKIP LOCKED` CTEs, and sets `has_more = any(c == batch_size for c in counts)`.
    * Opportunistic pruning runs inline only after committed `commit_precall_reservation`, `commit_post_response`, or `commit_handoff_or_return`, gated by `time.monotonic()` cooldown and `_prune_inflight: bool`, catching exceptions and calling `telemetry.record_store_error("postgres")` without failing the committed call.
  * **Additional parity & robustness behaviors (`580cd391`):** Cold-path `_ensure_root_hash_if_missing` recovery from `ledger_entries` (`seq = 0`, partition-bounded for generated IDs); `_normalize_trace_id` converting `""` / `"0" * 32` to `None`; `GREATEST(..., EXCLUDED.updated_at_utc)` monotonic timestamps in `upsert_epoch`/`upsert_pruned_watermark`; `upsert_tombstone` preserving `sealed_at_utc` when `EXCLUDED.expires_at_utc < existing.expires_at_utc`; `_validate_nonneg_int` checks on `update_epoch_watermarks`; `append_entry` skipping `read_clock()`; and `packages/kest-runtime/tests/test_store_parity.py` cross-backend regression suite.
  * **Transient retries & error scrubbing:** `NeedRetryEvalError` and `KestDeniedError` bypass SQLSTATE retries immediately. Contention SQLSTATEs `{"40001", "40P01"}` retry up to `max_retries` with uniform full jitter (`23505` fails closed without retrying). All other `Exception`s (covering `psycopg.Error`, `PoolTimeout`, and non-`psycopg` exceptions from caller-injected IAM/OAuth pool hooks) are scrubbed via `scrub_store_error` before raising `KestDeniedError` with `DenialCode.SESSION_STORE_UNAVAILABLE` on `initialize`/reads or `DenialCode.LEDGER_WRITE_FAILED` on writes/prunes (and caught without failing already-committed calls in `_maybe_opportunistic_prune`, except `EXECUTION_PERMIT_MISSING` which re-raises loudly). Wrap all Kest-owned pool/query I/O in `internal_io_scope()`.

#### 14. `packages/kest-runtime/src/kest_runtime/stores/__init__.py` (Modify)

* **Type / Scope:** Package exports.
* **Proposed Changes:** Export `PruneResult` eagerly from `stores/base.py`. Add module `__getattr__` lazy export for `PostgresCoalescedStore` without caching into module `globals()` (raising `ImportError("Install kest-runtime[postgres] to use PostgresCoalescedStore")` when `psycopg` is unavailable), add `if TYPE_CHECKING: from kest_runtime.stores.postgres_store import PostgresCoalescedStore`, and include both `"PruneResult"` and `"PostgresCoalescedStore"` in `__all__`.

#### 15. `packages/kest-runtime/src/kest_runtime/__init__.py` (Modify)

* **Type / Scope:** Package exports.
* **Proposed Changes:** Export `PruneResult` eagerly from `kest_runtime.stores.base`. Add module `__getattr__` lazy export for `PostgresCoalescedStore` without caching into module `globals()` (raising `ImportError("Install kest-runtime[postgres] to use PostgresCoalescedStore")` when `psycopg` is unavailable), add `if TYPE_CHECKING: from kest_runtime.stores.postgres_store import PostgresCoalescedStore`, and include both `"PruneResult"` and `"PostgresCoalescedStore"` in `__all__`.

#### 16. `packages/kest/src/kest/__init__.py` (Modify)

* **Type / Scope:** Meta-package exports.
* **Proposed Changes:** Export `PruneResult` eagerly from `kest_runtime.stores.base`. Add module `__getattr__` lazy export for `PostgresCoalescedStore` without caching into module `globals()` (raising `ImportError("Install kest[postgres] to use PostgresCoalescedStore")` when `psycopg` is unavailable), add `if TYPE_CHECKING: from kest_runtime.stores.postgres_store import PostgresCoalescedStore`, and include both `"PruneResult"` and `"PostgresCoalescedStore"` in `__all__`.

#### 17. `packages/kest-runtime/src/kest_runtime/otel.py` (Modify)

* **Type / Scope:** Telemetry attributes and metrics.
* **Proposed Changes:**
  * Add `record_reclaimed_late_arrival(self, store_name: str) -> None` -> increments `kest_lease_reclaimed_late_arrivals_total` (`self._lease_reclaimed_late_arrivals_total.add(1, {"store": store_name})`, unit `"1"`, `store_name` in `{"sqlite", "postgres", "memory", "unknown"}`).
  * Add `record_postgres_pool_wait(self, duration_ms: float) -> None` -> records `kest_postgres_pool_wait_duration_ms` (`self._postgres_pool_wait_duration_ms.record(float(duration_ms), {"store": "postgres"})`, histogram, unit `"ms"`).
  * Add `record_postgres_tx_retry(self, sqlstate: str) -> None` -> increments `kest_postgres_tx_retries_total` (`self._postgres_tx_retries_total.add(1, {"store": "postgres", "sqlstate": sqlstate})`, unit `"1"`, `sqlstate` in `{"23505", "40001", "40P01"}`).
  * Add `record_postgres_pruned_rows(self, table: str, count: int) -> None` -> when `count > 0`, increments `kest_postgres_pruned_rows_total` (`self._postgres_pruned_rows_total.add(int(count), {"store": "postgres", "table": table})`, unit `"1"`, `table` in `{"session_state", "session_tombstones", "consumed_jtis", "unpersisted_handoff_heads"}`).
  * Add optional keyword argument `store_backend: str = ""` to `annotate_eval_span` and `annotate_aborted_eval_span` (`otel.py:91-180`; update `otel.py:15` docstring), setting span attribute `"kest.store_backend": store_backend` when non-empty.

#### 18. `packages/kest-runtime/src/kest_runtime/coordinator.py` (Modify)

* **Type / Scope:** Commit coordinator.
* **Proposed Changes:**
  * Replace hardcoded `store_name="sqlite"` at lines `611, 621, 805, 815, 982, 992, 1185, 1195, 1357, 1367` with `getattr(self.store, "backend_name", "unknown")` (`"session_state"` labels stay unchanged).
  * Add optional keyword argument `store_backend: str = "unknown"` to both `@staticmethod` helpers `_finalize_commit` (`line 384`) and `_handle_store_denied` (`line 424`), forward it to `tel.annotate_eval_span` (`line 398`) and `tel.annotate_aborted_eval_span` (`line 445`), and pass `store_backend=getattr(self.store, "backend_name", "unknown")` from every call site (keeping `store_name="session_state"` separate on read paths).
  * Wrap all raw `str(exc)` sites (`lines 526, 623, 739, 817, 890, 994, 1084, 1197, 1257, 1369`) in `scrub_store_error(str(exc))` from `stores/_scrub.py`.
  * At `coordinator.py:741-744` (`existing is None` in `commit_tool_response`), call `tel.record_reclaimed_late_arrival(store_name)` and raise `KestDeniedError(DenialCode.EXECUTION_PERMIT_MISSING, outcome_entry_id, trace_id, "inflight intent lease expired and reclaimed as INDETERMINATE")` (replacing `SESSION_STORE_UNAVAILABLE`).
  * At `coordinator.py:800-813` (`except KestDeniedError` on `commit_post_response`), call `tel.record_reclaimed_late_arrival(store_name)` when `denied.code == DenialCode.EXECUTION_PERMIT_MISSING` before calling `self._handle_store_denied(...)` (`coordinator.py:438-442` already excludes `EXECUTION_PERMIT_MISSING` and `SESSION_LOCKED` from `kest_store_errors_total`).
  * Skip redundant `await self.store.get_epoch_watermarks()` calls at `coordinator.py:506, 870, 1066` when `existing is not None` (assigning `max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch`), and replace the dead `try/except` block at `coordinator.py:1261-1283` (`existing is None` already raises at `line 1259`) with `max_be, max_re = existing.max_bundle_epoch, existing.max_revocation_epoch` (both referenced at `coordinator.py:1331`).

#### 19. `packages/kest-runtime/src/kest_runtime/runtime.py` (Modify)

* **Type / Scope:** Runtime entrypoint.
* **Proposed Changes:** Keep `self.clock = clock or (lambda: int(time.time()))` for local IDs/timestamps, but pass raw `clock=clock` (`None` when omitted) to `store.configure_identity(...)`.

#### 20. `packages/kest-runtime/tests/test_postgres_store.py` (Create)

* **Type / Scope:** PostgreSQL offline unit and live integration/concurrency test suite.
* **Proposed Changes:** Decorate all async tests with `@pytest.mark.asyncio` (`asyncio_mode = "strict"` in `pyproject.toml:32`).
  * **Offline fake-pipeline unit tests** (keeping local Docker-free `kest-runtime:test` at `--cov-fail-under=85`):
    * `__init__` / `from_conninfo` validation (`ValueError` on bad ints, `bool`, `NaN`/`inf`, `\x00`, schema name; nested `pool_kwargs["kwargs"]` merge preserving `prepare_threshold=None` and `open=False`).
    * `initialize()` version floor, empty/mismatched `kest_schema_version`, `agent_id is None` allowed on `initialize()` and rejected on per-agent methods, owned-pool cleanup on partial failure.
    * RT1/RT1b pipeline ordering (`set_config`, `pg_advisory_xact_lock`), conditional JTI replay `DENY` commit, fenced `commit_post_response` (`state is None` and `0` rows -> `EXECUTION_PERMIT_MISSING`), skipped `epoch_watermarks` writes.
    * SQLSTATE `23505`/`40001`/`40P01` retry/exhaustion, `NeedRetryEvalError` and `KestDeniedError` retry bypass, `scrub_store_error` coverage for `postgres(ql)://` DSNs and `passfile`/`sslpassword`/`sslkey`.
    * `prune_expired()` `has_more`, `parsed_created_utc <= now_utc` guard, tiered tombstone TTLs, opportunistic cooldown and error isolation via `telemetry.record_store_error("postgres")`.
    * `health_status()` 9-key contract, `check_readiness()` pass/fail/scrubbed `last_error`, `append_entry()` metadata population, `read_session_entries()` ordering and `limit <= 0 -> []`.
  * **Live PostgreSQL + PgBouncer tests** (session-scoped fixture on `KEST_TEST_PG_ADMIN_DSN` creates `kest_runtime_role` with password `kest_runtime_pw` and `kest_verifier_role` with password `kest_verifier_pw`; per-test fixture creates isolated schema `kest_t_<uuid8>`, applies `render_postgres_schema_sql(schema)` + 3-role grants, runs store tests via `KEST_TEST_PG_DSN`, and runs `DROP SCHEMA IF EXISTS {schema} CASCADE` on teardown; fails rather than skips when `KEST_CI_REQUIRE_PG=1`):
    * `initialize()` guards against PostgreSQL and PgBouncer `pool_mode = transaction` (`prepare_threshold=None`, no `SET search_path`, runtime-role `UPDATE`/`DELETE`/`TRUNCATE` rejection on `ledger_entries`).
    * Unseen-session `seq = 0` races (same and cross-agent `session_id`) with `created_at_utc` partition-pruning predicate on generated IDs.
    * Concurrent `ALLOW` and pure-`DENY` commits preserving contiguous `(seq, parent_hashes)` chains.
    * Cross-worker `approval_jti` and `pop_jti` replay rejection committing signed `DENY` entries (`APPROVAL_REPLAYED` / `TOKEN_ROLLBACK_DETECTED`).
    * Reclaimed-lease fencing (`delete_inflight == 0` and `state is None` -> `EXECUTION_PERMIT_MISSING`; expired/tombstoned pre-eval `get_snapshot` -> `SESSION_LOCKED`; neither increments `kest_store_errors_total`; `kest_lease_reclaimed_late_arrivals_total == 1`; unreclaimed in-flight call with `delete_inflight == 1` commits `OUTCOME`).
    * `prune_expired()` `SKIP LOCKED` skipping active `inflight_intents`, `parsed_created_utc <= now_utc` watermark guard, tiered tombstone TTLs, and `idx_consumed_jtis_agent_expires` range delete.
    * Cold-miss `unpersisted_handoff_heads` fallback: an unseen target session with prior denied `HandoffIn` entries remains open to matching `(agent_id, session_id)` while an expired session containing any admitted or non-`HandoffIn` entry stays sealed with `SESSION_LOCKED`.
    * `owns_pool=False` vs. `True` close lifecycle and `internal_io_scope()` tripwire cleanliness.

#### 21. `packages/kest-runtime/tests/test_runtime_unit.py` (Modify)

* **Type / Scope:** Unit tests.
* **Proposed Changes:** Verify `KestRuntime` passes `clock=None` by default to `configure_identity`, forwards explicit test clocks, uses `backend_name` in metrics and `kest.store_backend` span attribute, maps `existing is None` in `commit_tool_response` to `EXECUTION_PERMIT_MISSING` with `record_reclaimed_late_arrival`, skips redundant `get_epoch_watermarks()` calls when `existing` is present, and scrubs PostgreSQL DSNs via `stores/_scrub.py`.

#### 22. `packages/kest/tests/test_kest_meta.py` (Modify)

* **Type / Scope:** Meta-package export tests.
* **Proposed Changes:** Update `test_kest_reexports_all_runtime_symbols` so it verifies `PruneResult` eagerly, verifies `getattr(kest, "PostgresCoalescedStore")` identity when `psycopg` is installed, and then deletes `kest_runtime.stores.postgres_store` from `sys.modules` via `monkeypatch.delitem(sys.modules, "kest_runtime.stores.postgres_store", raising=False)` and sets `monkeypatch.setitem(sys.modules, "psycopg", None)` before asserting that `getattr(kest, "PostgresCoalescedStore")` raises `ImportError` naming `kest[postgres]`.

#### 23. `packages/kest-devtools/moon.yml` (Modify)

* **Type / Scope:** Moon task configuration.
* **Proposed Changes:** Append `'$KEST_TEST_PG_DSN'`, `'$KEST_TEST_PG_ADMIN_DSN'`, `'$KEST_TEST_PG_VERIFIER_DSN'`, and `'$KEST_CI_REQUIRE_PG'` to `tasks.test.inputs`.

#### 24. `packages/kest-devtools/src/kest_devtools/cli.py` (Modify)

* **Type / Scope:** CLI command surface.
* **Proposed Changes:**
  * Register `db_app = typer.Typer(name="db", no_args_is_help=True)` via `app.add_typer(db_app, name="db")` with `@db_app.command("schema")`: `--backend` required (`"postgres"` only; reject `"sqlite"` via `DevtoolsUsageError` noting SQLite tables initialize on store open), `--schema: str = "kest"`, `--partitioned: bool = False`. Catch `ValueError` from `validate_pg_schema_name` and raise `DevtoolsUsageError` (exit code `2`). Print raw SQL to stdout (no `--json`).
  * `kest verify`: change `--ledger` to `list[Path] | None = None`; require exactly one of `{--ledger, --pg-dsn-env, --jsonl}` (`0` or `>1` raises `DevtoolsUsageError`, exit code `2`). Validate `--pg-dsn-env` and `--witness-pg-dsn-env` against `\A[A-Za-z_][A-Za-z0-9_]*\Z` (rejecting raw URIs/conninfo strings and unset/empty env vars). Options: `--schema: str | None = None` (defaults to `"kest"` when any PG source—primary `--pg-dsn-env` or witness `--witness-pg-dsn-env`—is provided; explicit `--schema` without any PG source raises `DevtoolsUsageError`), `--witness-schema: str | None = None` (defaults to effective `--schema`, or `"kest"` when primary is non-PG and witness uses `--witness-pg-dsn-env`; valid only with `--witness-pg-dsn-env`), `--agent-id: str | None = None`, `--session-id: str | None = None`, `--since: int | None = None`, `--until: int | None = None` (`>= 0`, `since <= until`; valid only with `--pg-dsn-env` or `--jsonl`), `--session-state-jsonl: Path | None = None`, and `--unpersisted-heads-jsonl: Path | None = None` (valid only with `--jsonl`; `--unpersisted-heads-jsonl` requires `--session-state-jsonl`). Repeatable witness flags (cross-mode combinations allowed): `--witness-ledger: list[Path] | None`, `--witness-pg-dsn-env: list[str] | None`, `--witness-jsonl: list[Path] | None`, `--witness-agent-id: list[str] | None` (valid only when primary or witness source is PG or JSONL).
  * `kest explain`: keep `--session-id: str` required (`...`). Require exactly one of `{--ledger: list[Path] | None, --pg-dsn-env: str | None, --jsonl: Path | None}` and apply the same `--pg-dsn-env` regex/unset check as `kest verify`. Optional: `--schema: str | None = None` (`--pg-dsn-env` only, default `"kest"`), `--session-state-jsonl: Path | None = None` (`--jsonl` only), `--agent-id: str | None = None` (`--pg-dsn-env` or `--jsonl` only). Do not add `--witness-*`, `--unpersisted-heads-jsonl`, `--since`, or `--until` to `explain`.

#### 25. `packages/kest-devtools/src/kest_devtools/verify.py` (Modify)

* **Type / Scope:** Ledger verification logic.
* **Proposed Changes:**
  * Keep `verify_ledger_files` signature backward compatible (adding optional cross-mode witness parameters `witness_pg_dsn_envs`, `witness_schema`, `witness_jsonl_paths`, and `witness_agent_ids`); add `verify_postgres_ledger` and `verify_jsonl_ledger`.
  * Read-only live PostgreSQL loader: lazy `psycopg` import (raising `DevtoolsUsageError("Install kest-devtools[postgres] to use --pg-dsn-env or --witness-pg-dsn-env")`, exit code `2`, when `psycopg` is unavailable), one `REPEATABLE READ READ ONLY` transaction, `prepare_threshold=None`, ordered server-side cursor.
  * Stdlib JSONL stream reader: seekable regular files only (reject `stdin`/FIFOs with `DevtoolsUsageError`); skip blank lines; malformed JSON or non-`dict` lines raise `DevtoolsUsageError`; enforce strict monotonic `(agent_id, session_id, seq)` order. Required keys:
    * `--jsonl`: `entry_id`, `agent_id`, `session_id`, `seq`, `parent_hashes_json`, `event_kind`, `denial_code`, `entry_sha256`, `jws_compact`, `created_at_utc` (optional `worker_instance_id`, `trace_id`).
    * `--session-state-jsonl`: `agent_id`, `session_id`, `next_seq`, `tip_hash`, `expires_at_utc`, `root_hash` (plus `scope_taints_json`, `coi_locks_json`, `state_version` when passed to `explain`).
    * `--unpersisted-heads-jsonl`: `agent_id`, `session_id`, `root_hash`, `next_seq`, `tip_hash`, `expires_at_utc`.
  * Add `require_agent_id: bool = False` to `check_row_column_consistency` (reusing `_is_strict_int` and `_values_equal_strict` at `verify.py:69-76`; passing `require_agent_id=True` on PG/JSONL and leaving SQLite's `False` default unchanged because SQLite `ledger_entries` has no `agent_id` column).
  * Implement the §7 bidirectional Rust-authoritative algorithm: explicit witness pass first (plus full-chain verification of co-resident witness agent partitions under `source_id=0` when both `--agent-id` and `--witness-agent-id` are supplied on a shared PG/JSONL source), single `kest_kernel.verify_ledger_chain` call per session (deferring slices with `witnessed_peer`), `_check_issuer_kid_partition` strictly **after** Rust signature verification per `agent_id` partition, batched lookup via `idx_ledger_entries_session_entry` or JSONL Pass 2, and topological ordering of `deferred_sessions` for multi-hop co-resident handoffs. Partition candidate witness rows by `(source_id, witness_source_label, witness_agent_id)` (excluding the referencing session's co-resident `agent_id`), rewrite `"witness-<i>"` labels to `f"pg:{schema}:{agent_id}"` or `f"{jsonl_path}:{agent_id}"` (`verify.py:1058-1066`), and fail with `witness_checks` entry `{"peer_ledger": None, "session_id": peer_session_id, "witnessed_entry_id": peer_entry_id, "verified": False, "reason": "ambiguous peer witness entry across multiple agent_id partitions; pass --witness-agent-id"}` if two witness partitions match the same `(session_id, entry_id)` with different `entry_sha256`.
  * Honor `--allow-archived-prefix` (`verify.py:1010-1012`). Emit `segments_verified: 0` and `segment_chain_verified: null` on PG/JSONL (preserving SQLite values); emit `archived_prefix_sessions: int` across SQLite/PG/JSONL (counting distinct verified `session_id`s whose minimum `seq > 0` when `--allow-archived-prefix` is enabled; `0` otherwise).
  * Emit `completeness_scope: "intra_session_only"` on SQLite, on `--jsonl` without `--session-state-jsonl`, and whenever `--since`/`--until` is set (`--agent-id` and `--session-id` keep `"active_heads_checked"` scoped to matching agent/session when heads are provided). Under `"active_heads_checked"`, verify every unpruned head in both `session_state` and `unpersisted_handoff_heads` (`expires_at_utc >= server_now_utc` in live PG; `expires_at_utc >= max_seen_created_at_utc` in JSONL, or `>= 0` when empty)—failing closed if `next_seq < 0`, if `next_seq == 0` while verified ledger rows exist for `(agent_id, session_id)`, or if `root_hash` is `NULL`/empty when `min_seq == 0`—matches verified ledger rows (`max_seq + 1 == next_seq`, `last_entry_sha256 == tip_hash`, and `seq0_entry_sha256 == root_hash`). Append `{session_id, entry_id: "session_state" | "unpersisted_handoff_heads", seq: next_seq, reason: ...}` to `failures` on orphan heads, truncated tails, extra rows (`max_seq + 1 > next_seq`), hash mismatches, or if the same `(agent_id, session_id)` appears in both `session_state` and `unpersisted_handoff_heads`.

#### 26. `packages/kest-devtools/src/kest_devtools/explain.py` (Modify)

* **Type / Scope:** Causal session explanation logic.
* **Proposed Changes:** Keep `explain_session` signature backward compatible; add `explain_postgres_session` and `explain_jsonl_session` reusing loaders from `verify.py`. Add `--agent-id` filtering (auto-selecting unique match or raising usage error listing candidate `agent_id` values), enforce `_check_issuer_kid_partition` strictly after Rust verification, honor `--allow-archived-prefix` on unsegmented streams (`explain.py:210-212`), and preserve `causal_summary.session_state_complete: bool`.

#### 27. `packages/kest-devtools/tests/test_verify_postgres_jsonl.py` (Create)

* **Type / Scope:** CLI verification tests for PostgreSQL and JSONL.
* **Proposed Changes:** Decorate async fixtures/tests with `@pytest.mark.asyncio`. Test live `REPEATABLE READ READ ONLY` verification using per-test `kest_t_<uuid8>` schemas and `KEST_TEST_PG_VERIFIER_DSN` (direct `:5432` in `python-sdk-and-bdd`, PgBouncer `:6432` in `postgres-compat-matrix`, required when `KEST_CI_REQUIRE_PG=1`). Test `--agent-id`, `--witness-agent-id`, `--witness-schema`, `--session-id`, `--since`, `--until`, `psql row_to_json` JSONL exports preserving `null` vs. `""` and integer types, blank-line skip, malformed JSON/non-`dict` rejection, unsorted JSONL rejection, non-seekable FIFO/`stdin` rejection, `bool` vs. `int` rejection, single Rust `verify_ledger_chain` call per session (two file passes over seekable JSONL when resolving `witnessed_peer`), cross-agent `(session_id, entry_id)` witness ambiguity failure, `--allow-archived-prefix` on both `verify` and `explain` (`segments_verified: 0`, `segment_chain_verified: null`, `archived_prefix_sessions`), `unpersisted_handoff_heads` active-head checks and duplicate-table conflict failure, `session_state` orphan/truncation/extra-row/hash-mismatch failures, and `completeness_scope` (`"intra_session_only"` when `--session-state-jsonl` is omitted or `--since`/`--until` is set; `"active_heads_checked"` when scoped by `--agent-id`/`--session-id` with heads).

#### 28. `packages/kest-devtools/tests/test_cli_m1.py` (Modify)

* **Type / Scope:** CLI smoke and schema tests.
* **Proposed Changes:** Verify `kest db schema --backend postgres` (default and `--partitioned` including `ledger_entries_default`), `--backend sqlite` rejection, no `tx_id xid8`, no `SET search_path`, no `app.kest_agent_id`, composite PK, all 8 secondary index names, commented 3-role grants (`REVOKE UPDATE, DELETE, TRUNCATE`), commented `agent_id = current_user` RLS template plus companion `kest_verifier_select_<table>` policies (8 `agent_id`-keyed tables; 9 DDL tables total, no 10th table), invalid schema rejection, `0`-of-3 and `>1`-of-3 source rejection on `verify` and `explain`, `--pg-dsn-env` regex rejection, `--schema` cross-mode rejection, and `--unpersisted-heads-jsonl` validation.

#### 29. `.github/workflows/ci.yml` (Modify)

* **Type / Scope:** CI pipeline configuration.
* **Proposed Changes:**
  * In `postgres-compat-matrix` (`postgres:14-alpine` and `postgres:17-alpine` + PgBouncer `pool_mode = transaction`), run `test_postgres_store.py`, `test_store_parity.py`, `kest audit runtime packages/kest-runtime/tests/test_postgres_store.py`, `test_verify_postgres_jsonl.py`, and `tests/bdd/test_uj_pg_v22.py` with `KEST_CI_REQUIRE_PG=1` (and `python-sdk-and-bdd` runs `kest-monorepo:bdd-pg` and all 9 examples).
  * In `website` job: verify `test -f dist/guides/postgres-deployments/index.html`.

#### 30. `docs/designs/postgres-coalesced-store.md` (Modify)

* **Type / Scope:** Feature specification (`Status: Approved`).
* **Proposed Changes:** Keep normative contract aligned with `580cd391` parity reconciliation and cross-reference `packages/kest-runtime/tests/test_store_parity.py` and `tests/bdd/test_uj_pg_v22.py`.

#### 31. `docs/designs/README.md` (Modify)

* **Type / Scope:** Design index.
* **Proposed Changes:** Sync `postgres-coalesced-store.md` status to `Approved` upon sign-off.

#### 32. `docs/designs/v2.2-stateless-deployments-and-mcp-verifier.md` (Modify)

* **Type / Scope:** Umbrella HLD.
* **Proposed Changes:** Sync 9-table schema list, `EXECUTION_PERMIT_MISSING` reclaimed-lease fencing, opportunistic `prune_expired()`, and `completeness_scope` with finalized Spec 1.

#### 33. `docs/security/assurance-case.md` (Modify)

* **Type / Scope:** Security assurance case.
* **Proposed Changes:** Add PostgreSQL trust boundary, `current_user` RLS scope (8 `agent_id`-keyed tables), and `scrub_store_error` note.

#### 34. `ROADMAP.md` (Modify)

* **Type / Scope:** Release roadmap.
* **Proposed Changes:** Check off Spec 1 design deliverable and record implementation milestone status.

#### 35. `README.md` (Modify)

* **Type / Scope:** Repository overview.
* **Proposed Changes:** Add `kest[postgres]` installation note.

#### 36. `website/src/content/docs/guides/postgres-deployments.md` (Create)

* **Type / Scope:** Operations guide.
* **Proposed Changes:** Document `kest db schema`, AWS RDS SigV4 / Databricks Lakebase OAuth pool-injection recipes, `idle_in_transaction_session_timeout`, `current_user` RLS + optional `kest_role_agents` lookup-table example, and CDC/SIEM delegation.

#### 37. `website/astro.config.mjs` (Modify)

* **Type / Scope:** Website sidebar config.
* **Proposed Changes:** Add `{ label: 'PostgreSQL Stateless Deployments', slug: 'guides/postgres-deployments' }` under `'Production, CI & Operations'` at `website/astro.config.mjs:82-90`.

#### 38. `website/src/content/docs/guides/auditing-and-forensics.md` (Modify)

* **Type / Scope:** Operations guide.
* **Proposed Changes:** Document `--pg-dsn-env`, `psql` snapshot JSONL export recipe, bidirectional witness checks, and `completeness_scope`.

#### 39. `website/src/content/docs/guides/production-rollout.md` (Modify)

* **Type / Scope:** Operations guide.
* **Proposed Changes:** Document stateless PostgreSQL deployments and `±60s` NTP requirement.

#### 40. `website/src/content/docs/reference/python-sdk.md` (Modify)

* **Type / Scope:** API reference.
* **Proposed Changes:** Document `PostgresCoalescedStore`, `PruneResult`, `check_readiness()`, and new metrics.

#### 41. `website/src/content/docs/reference/cli.mdx` (Modify)

* **Type / Scope:** CLI reference.
* **Proposed Changes:** Document `kest db schema --backend postgres` and new `verify`/`explain` flags (following `.agents/rules/release-version-sync.md` at release time).

#### 42. `packages/kest-devtools/skills/kest-app-integrate/SKILL.md` (Modify)

* **Type / Scope:** Bundled user skill (validated by `kest-devtools:validate-skills`, `packages/kest-devtools/moon.yml:98-109`).
* **Proposed Changes:** Reference `PostgresCoalescedStore` for stateless multi-replica deployments.

#### 43. `packages/kest-devtools/skills/kest-ledger-analyze/SKILL.md` (Modify)

* **Type / Scope:** Bundled user skill (validated by `kest-devtools:validate-skills`, `packages/kest-devtools/moon.yml:98-109`).
* **Proposed Changes:** Reference `--pg-dsn-env`, `--jsonl`, and `completeness_scope`.

#### 44. `.agents/skills/kest-v2-architecture/SKILL.md` (Modify)

* **Type / Scope:** Repository architecture skill.
* **Proposed Changes:** Note `PostgresCoalescedStore` and shared `_engine.py` pure helpers.

### Verification Plan

* **Rust Kernel (Unchanged Baseline):** `proto run cargo -- test --workspace` and `proto run cargo -- clippy --workspace --all-targets -- -D warnings` pass with no edits to `crates/kest-kernel` or `crates/kest-py`.
* **Lockfile, Unit, Integration & Coverage Tests:** `proto run moon -- run kest-monorepo:uv-lock-check kest-runtime:test kest-devtools:test kest:test kest-monorepo:bdd-m1 kest-monorepo:bdd-m2` and `proto run uv -- run --no-sync pytest packages/kest-runtime/tests --cov=kest_runtime --cov-report=term-missing --cov-fail-under=85` pass (locally without Docker and in CI with `KEST_TEST_PG_ADMIN_DSN`, `KEST_TEST_PG_DSN`, `KEST_TEST_PG_VERIFIER_DSN`, `KEST_CI_REQUIRE_PG=1`).
* **PostgreSQL + PgBouncer CI Matrix:** Execute `test_postgres_store.py` and `test_verify_postgres_jsonl.py` against `postgres:14-alpine`, `postgres:17-alpine`, and PgBouncer `pool_mode = transaction` with zero skipped PostgreSQL tests (`KEST_CI_REQUIRE_PG=1`).
* **Static Analysis & Linting:** `proto run moon -- run kest-runtime:lint kest-runtime:format kest-runtime:typecheck kest-devtools:lint kest-devtools:format kest-devtools:typecheck kest:lint kest:format kest:typecheck`.
* **Runtime Tripwire Audit:** `KEST_TEST_PG_ADMIN_DSN=... KEST_TEST_PG_DSN=... KEST_CI_REQUIRE_PG=1 proto run uv -- run --no-sync kest audit runtime packages/kest-runtime/tests/test_postgres_store.py` passes with zero tripwire `EXECUTION_PERMIT_MISSING` failures on Kest-owned PostgreSQL pool/query I/O (distinct from the reclaimed-lease test case that intentionally asserts `DenialCode.EXECUTION_PERMIT_MISSING`).
* **Docs, Skills, Website & Security Checks:** Run `bun install --frozen-lockfile`, `bun run typecheck`, `bun run build`, `bun run verify:links`, and `test -f dist/guides/postgres-deployments/index.html` inside `website/`, plus `proto run moon -- run kest-devtools:validate-skills kest-monorepo:verify-release-docs-and-examples kest-monorepo:security-audit`.

*Drafted with EGM*
