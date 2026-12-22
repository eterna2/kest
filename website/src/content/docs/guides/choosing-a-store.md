---
title: "Choosing a Store: SQLite vs. PostgreSQL"
description: Understand how Kest's coalesced stores work, what SQLite and PostgreSQL share identically, where they diverge by design, and which backend fits your deployment topology.
---

Kest stores **hot mutable security state** (session taints, Chinese Wall / Conflict of Interest (CoI) locks, single-use JWT IDs (JTIs), anti-rollback epoch watermarks, in-flight leases, and expired-session tombstones) and the **append-only signed audit ledger** (`ledger_entries`) inside one atomic database transaction. This avoids split-brain bugs between a separate cache (like Redis) and a separate log writer.

Kest ships three implementations of `SessionStateStore` and `LineageStore`:

- **`SqliteCoalescedStore`** — single-host, local-disk Write-Ahead Logging (WAL) store for CLI/desktop/edge agents, single-VM daemons, and `replicas: 1` pod-pinned workers.
- **`PostgresCoalescedStore`** — multi-replica stateless PostgreSQL `14+` store for Kubernetes `Deployment`s, Horizontal Pod Autoscaler (HPA) autoscaling, Cloud Run, ECS, and shared MCP servers.
- **`InMemoryCoalescedStore`** — deterministic, non-durable store strictly for unit tests.

---

## 1. Which Store Should I Use?

```text
Is this a unit test or short-lived deterministic CI check?
  ├─ YES ──▶ InMemoryCoalescedStore (non-durable; never use in production)
  └─ NO
      │
      ▼
Do multiple pods, containers, or processes serve the same agent_id?
(or do you run RollingUpdate, HPA, Cloud Run, ECS, or a shared MCP server?)
  ├─ YES ──▶ PostgresCoalescedStore (stateless replicas, no PVCs)
  │            Guide: /guides/postgres-deployments/
  └─ NO
      │
      ▼
Single host, local disk, or StatefulSet (replicas: 1) with ReadWriteOnce PVC
  └─ YES ──▶ SqliteCoalescedStore (zero external DB; synchronous="FULL")
               Guide: /guides/sqlite-ledger-operations/
```

| Workload / Topology | Recommended Store | Why |
| :--- | :--- | :--- |
| Unit tests & fast deterministic CI | `InMemoryCoalescedStore` | Zero disk or DB setup; authorization/state-engine parity in memory (not full lifecycle API parity—lacks `initialize()`, `check_readiness()`, `prune_expired()`, and `close(timeout_seconds=...)`). Zero durability. |
| Local dev, demos, notebooks | `SqliteCoalescedStore` | Single local file (`kest.db`), zero external infrastructure, offline `kest verify`. |
| CLI tools, desktop apps, edge agents, single-VM daemons | `SqliteCoalescedStore` (`synchronous="FULL"`) | Runs entirely in-process on local disk with optional generation rotation and OTLP tailing. |
| Isolated `replicas: 1` worker (`StatefulSet` + `ReadWriteOnce` block PersistentVolumeClaim / PVC) | `SqliteCoalescedStore` (`synchronous="FULL"`, `RotationConfig`, `ArchiveSink`) | Predictable single-writer ownership with `.kest.lock` fencing and bounded local disk usage. |
| Multi-replica Kubernetes `Deployment` / HPA autoscaling | `PostgresCoalescedStore` | Shares taints, Chinese Wall locks, `consumed_jtis`, and `epoch_watermarks` across pods with zero PVCs. |
| Cloud Run, AWS ECS / Fargate, serverless containers | `PostgresCoalescedStore` (`min_size=0`, `opportunistic_prune_cooldown_seconds=60.0` or CronJob) | No persistent disk required; `min_size=0` and zero background polling preserve scale-to-zero. |
| Shared MCP server behind a load balancer | `PostgresCoalescedStore` | Serializes concurrent calls per `(agent_id, session_id)` and rejects cross-pod `pop_jti` (Proof-of-Possession, PoP) / `approval_jti` replays. |
| Strict multi-agent DB isolation (`agent_id = current_user` Row Level Security / RLS) | `PostgresCoalescedStore` | Optional Row Level Security enforces tenant boundaries inside PostgreSQL itself. |

> **Rule of thumb:** Start locally with `SqliteCoalescedStore`. Switch to `PostgresCoalescedStore` the moment a deployment scales past one writer, runs without a local block PVC, or needs multiple pods to share replay/watermark state. **Never** run two SQLite pods against NFS, SMB, EFS, or `ReadWriteMany` volumes.

---

## 2. How Both Stores Work (The Coalesced Store Model)

Every guarded tool call, handoff, and quarantined return follows the same two-phase write-ahead transaction in `CoalescedCommitCoordinator` and the shared pure engine (`kest_runtime.stores._engine`):

```text
  Caller / Agent                  KestRuntime + Rust Kernel            Coalesced Store (SQLite or PG)
        │                                     │                                     │
        ├── guard(session, tool, args) ──────▶│                                     │
        │                                     ├── 1. get_snapshot(...) ────────────▶│
        │                                     │◀─ state, active/expired leases, ────┤
        │                                     │   JTIs, epoch_watermarks            │
        │                                     │                                     │
        │                                     ├── 2. Evaluate Stage 1A/1B + Cedar   │
        │                                     │      (pure Rust, zero I/O)          │
        │                                     │                                     │
        │                                     ├── 3. commit_precall_reservation() ─▶│ [ATOMIC TX]
        │                                     │      - Reclaim expired leases as    │  • ledger_entries: INTENT
        │                                     │        INDETERMINATE if present     │  • inflight_intents: +lease
        │                                     │      - Re-check rollback/lock/JTI/  │  • session_state: upsert
        │                                     │        CoI/taint growth under lock  │  • consumed_jtis (if Allow)
        │                                     │◀─ CommitResult (or NeedRetryEval) ──┤
        │◀─ ExecutionPermit ──────────────────┤                                     │
        │                                                                           │
        │   (tool executes externally)                                              │
        │                                                                           │
        ├── permit.inspect_response(bytes) ──▶│                                     │
        │                                     ├── 4. Evaluate post-response zones   │
        │                                     ├── 5. commit_post_response() ───────▶│ [ATOMIC TX]
        │                                     │      - Fence-delete inflight lease  │  • inflight_intents: -lease
        │                                     │        (0 rows → EXECUTION_PERMIT_  │  • ledger_entries: OUTCOME
        │                                     │         MISSING, no extra row)      │    or DENY (locks on CoI)
        │                                     │◀─ ResponseGateResult ───────────────┤  • session_state: upsert
```

Because state updates and signed ledger appends share **one transaction**, a crash cannot leave a tool call allowed without an `INTENT` record, or a `DENY` recorded without updating session lock/taint state. If a worker crashes or freezes past `lease_expires_at_utc`, the next call reclaims the orphaned lease by applying its conservative worst-case taints/zones and appending an `INDETERMINATE` entry. If the stalled worker wakes up later, its fenced delete finds `0` rows and fails closed with `DenialCode.EXECUTION_PERMIT_MISSING`.

### Shared Security Guarantees (Identical on SQLite & PostgreSQL)

Both stores delegate core rules to the same pure helpers in `kest_runtime.stores._engine`:

| Guarantee | Enforced Behavior on Both Backends |
| :--- | :--- |
| **Fail-closed & zero globals** | Unavailable stores, corrupted state, or uninitialized handles raise `KestDeniedError` (`SESSION_STORE_UNAVAILABLE` or `LEDGER_WRITE_FAILED`). State lives on explicit `KestRuntime` / store instances. |
| **Single-`agent_id` ownership** | Rebinding an already-configured store to a second distinct `agent_id` raises `ValueError`. Separate agents use separate store instances (which can share one PostgreSQL pool); in-process child subagents sharing a parent's store (SQLite or PostgreSQL) pass `bind_store_identity=False`. |
| **Strict input validation** | `agent_id` and `worker_instance_id` must be non-empty, free of `\x00`, and `<= 256` UTF-8 bytes. `session_id` rejects `\x00`. TTLs and caps must be positive `int` (not `bool`). `update_epoch_watermarks` validates all three arguments (`max_bundle_epoch`, `max_revocation_epoch`, `now_utc`) against negative `int` and `bool` on SQLite and PostgreSQL (and PostgreSQL persists post-lock `clock_timestamp()`). |
| **Single-use JTI precedence & non-burn** | In `commit_precall_reservation`, replayed `approval_jti` fails closed (`APPROVAL_REPLAYED`) ahead of `CHINESE_WALL_CONFLICT` and taint-growth retry. In `commit_handoff_or_return`, `CHINESE_WALL_CONFLICT` (`HandoffIn`) and `UPWARD_TAINT_REJECTED` (`ResultReturn`) run first, and replayed `pop_jti` (`TOKEN_ROLLBACK_DETECTED`) fails closed ahead of `MANIFEST_CEILING_EXCEEDED`. Valid fresh JTIs are **not** burned when later checks deny or retry. Stored expiry is floored to `max(jti_exp + 60, now_utc + 60)` to tolerate pod clock lag. |
| **Chinese Wall (`CoI`) exclusivity** | Checked across persisted `observed_zones`, locked `coi_locks`, and unresolved in-flight leases (including unrecovered expired leases on post-response checks). Post-response conflicts lock the session (`POST_RESPONSE_ZONE_VIOLATION`). |
| **Session sealing & tombstones** | Expired sessions return `SESSION_LOCKED`. Pruned IDs write tiered tombstones (`2 * session_ttl_seconds` for generated `sess-<unix_sec_10d>-<hex32>` IDs; `custom_tombstone_ttl_seconds`, default `604_800`, for custom IDs). Tombstone `expires_at_utc` is monotonic, `sealed_at_utc` is preserved on shorter conflicts, `MAX_FUTURE_CLOCK_SKEW_SECONDS = 300`, and `max_pruned_created_utc` (stored in `epoch_watermarks` on SQLite vs. `pruned_watermarks` on PostgreSQL) advances **only** from expired authenticated `session_state` rows when `parsed_created_utc <= now_utc` (never unauthenticated `HandoffIn` denials). |
| **Anti-rollback watermarks** | `max_bundle_epoch`, `max_revocation_epoch`, and `updated_at_utc` never move backward. `bundle_epoch` allows a 1-epoch rolling grace window; `revocation_epoch` has zero grace window. |
| **Payload-free ledger & trace normalization** | `ledger_entries` stores signed JWS metadata and SHA-256 hashes only—never raw tool arguments, outputs, or secrets. All-zero OTel `trace_id` values normalize to `None`. |
| **Readiness, pruning, lookup & shutdown APIs** | Both expose side-effect-free `await store.check_readiness() -> bool`, bounded `await store.prune_expired(batch_size=500) -> PruneResult`, and `await store.close(timeout_seconds=10.0)`. All 3 stores also expose `await store.has_entry(session_id, entry_id) -> bool`. |

---

## 3. Where SQLite and PostgreSQL Differ by Design

These differences reflect single-host file storage vs. distributed multi-replica databases and are intentional:

| Dimension | `SqliteCoalescedStore` | `PostgresCoalescedStore` |
| :--- | :--- | :--- |
| **Install extra** | Included in `kest` / `kest-runtime` | `kest[postgres]` / `kest-runtime[postgres]` (`psycopg[binary,pool]>=3.2`) |
| **Runtime topology** | Single writer (`StatefulSet` / `Recreate` + `ReadWriteOnce` block PVC) | Stateless replicas (`Deployment`, Cloud Run, ECS, no PVCs) |
| **Concurrency & locking** | Dedicated single-thread `ThreadPoolExecutor(1)`, `BEGIN IMMEDIATE`, `busy_timeout = 5000`, OS file lock `.kest.lock` | `READ COMMITTED`, `psycopg` v3 `conn.pipeline()`, `SELECT ... FOR UPDATE`, injective length-prefixed `pg_advisory_xact_lock` on unseen `seq = 0` sessions (extra round-trip / RTT) |
| **Transient retry policy** | SQLite `busy_timeout = 5000` handles lock waits; no SQLSTATE retry loop | Full-jitter retries (`max_retries=3`) for `40001` and `40P01` only. Unique violations (`23505`), `NeedRetryEvalError`, and `KestDeniedError` fail fast without retry |
| **Schema & DDL ownership** | `initialize()` creates tables/triggers and runs additive `PRAGMA user_version = 1` migrations | **Zero runtime DDL.** Provision out-of-band with `kest db schema --backend postgres [--partitioned]` |
| **Multi-agent isolation** | One `.db` file / `.segments/` directory per `agent_id` | `agent_id` column on all 8 data tables + optional RLS (`agent_id = current_user`) |
| **Clock authority** | Host wall clock (or injected `clock=`) | PostgreSQL `clock_timestamp()` strictly post-lock (unless `clock_override=` is set—do **not** pass `clock=` to `KestRuntime.from_bundle(...)` in production PG deployments, as it silently sets `_clock_override`) |
| **`ledger_entries` keys** | PK `entry_id`, `UNIQUE(session_id, seq)` | Partition-compatible PK `(created_at_utc, entry_id)`, non-unique `(agent_id, session_id, seq)` and `(session_id, entry_id)` indexes |
| **Database-level append-only guards** | SQLite `BEFORE INSERT` (after seal), `BEFORE UPDATE`, `BEFORE DELETE` triggers + `segment_meta` immutability triggers | 3-role `REVOKE UPDATE, DELETE, TRUNCATE` grants + `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers (attach `BEFORE TRUNCATE` to every child partition) |
| **Hot-state pruning** | `lazy_prune()` inside `commit_precall_reservation`, `commit_handoff_or_return`, and generation rotation + optional `prune_expired()` | Zero inline `lazy_prune()`. Post-commit opportunistic `prune_expired()` (`60.0s` cooldown) or CronJob using `FOR UPDATE SKIP LOCKED` |
| **Table saturation caps** | Enforces `max_unpersisted_handoff_heads=10_000` and `max_tombstone_rows=100_000` | No fixed row-count cap; bounded via `SKIP LOCKED` pruning and DB storage quotas |
| **Retention, backups & SIEM** | In-process `RotationConfig`, `ArchiveSink`, `backup_live_state()`, and async `LedgerTailer` (`OtlpHttpJsonLogSink` / `OtelLogExporterSink`) | Database platform: declarative range partitioning, HA/PITR backups, WAL change data capture (CDC) / Lakebase Synced Tables (no idle pod polling) |
| **`health_status()` shape** | 14 keys (disk pressure, generation, archival, and tailer status) | 9 keys (`backend`, `initialized`, `closed`, `owns_pool`, `schema`, `agent_id`, `last_prune_at_utc`, `last_error`, `pool_stats`) |
| **`kest verify` `completeness_scope`** | `"intra_session_only"` (uses signed `segment_meta` + `prev_segment_sha256` for segment integrity) | `"active_heads_checked"` (cross-checks `ledger_entries` against `session_state` and `unpersisted_handoff_heads`; downgrades to `"intra_session_only"` when `--since`/`--until` are passed) |

---

## 4. Migrating from SQLite to PostgreSQL

Your policy bundle, signed manifest, `TrustBundle`, `KestRuntime.guard(...)` code, and `CoalescedCommitCoordinator` stay identical. When outgrowing a single host:

1. **Install & provision PostgreSQL:** Install `kest[postgres]`, run `kest db schema --backend postgres --schema kest [--partitioned]` as your migration role, and apply least-privilege grants (plus optional RLS policies).
2. **Swap the store constructor:** Replace `SqliteCoalescedStore("/data/kest.db", ...)` with `PostgresCoalescedStore(pool, schema="kest", agent_id=..., owns_pool=False)` (or `from_conninfo(...)`).
3. **Carry anti-rollback watermarks forward:** Before serving traffic on PostgreSQL, read `(max_be, max_re)` from SQLite via `await sqlite_store.get_epoch_watermarks()` and seed PostgreSQL via `await pg_store.update_epoch_watermarks(max_be, max_re, now_utc)` (or roll forward to a higher `bundle_epoch`). Do **not** let watermarks silently reset to `0`.
4. **Update probes & deployment kind:** Switch `StatefulSet` + `ReadWriteOnce` PVC to a stateless `Deployment` (or Cloud Run / ECS), wire `/readyz` to `await store.check_readiness()`, and close the store/pool cleanly on `SIGTERM`.
5. **Move archival & SIEM shipping to the platform:** Replace `RotationConfig` / `ArchiveSink` / `LedgerTailer` with range partitioning, PITR backups, and WAL CDC / Synced Tables.
6. **Keep cross-mode auditability:** If some peer services still run SQLite while others move to PostgreSQL, `kest verify` supports bidirectional checks across both (`--ledger` with `--witness-pg-dsn-env`, or `--pg-dsn-env` with `--witness-ledger`).

---

## 5. Next Steps

- **Single-host deep dive:** [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) — `StatefulSet`, `RotationConfig`, `ArchiveSink`, `backup_live_state()`, `LedgerTailer`, and 14-key `health_status()`.
- **Multi-replica deep dive:** [PostgreSQL Stateless Deployments](/guides/postgres-deployments/) — zero-DDL schema, 3-role grants, append-only triggers, partitioning, RLS, FastAPI lifespan, `SKIP LOCKED` pruning, and managed-PG matrix.
- **Rollout & verification:** [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) · [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) · [Python SDK (`kest_runtime`)](/reference/python-sdk/) · [`kest` CLI Reference](/reference/cli/)
- **Runnable examples:** [SQLite Ledger Lifecycle & SIEM Example](/examples/sqlite-ledger-lifecycle/) · [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)
