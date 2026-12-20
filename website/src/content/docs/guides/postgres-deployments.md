---
title: PostgreSQL Stateless Deployments
description: Deploy multi-replica Kest v2.2 agents and MCP servers on PostgreSQL 14+ behind transaction-mode poolers with zero runtime DDL, least-privilege roles, RLS, lease fencing, pruning, and external CDC/SIEM shipping.
---

`PostgresCoalescedStore` lets multiple stateless Python agent or MCP server replicas share one PostgreSQL `14+` database without a `StatefulSet` or persistent volume claim (PVC). Agent pods run as Kubernetes `Deployment`s, Cloud Run services, or ECS tasks behind transaction-mode connection poolers (PgBouncer, Supavisor, RDS Proxy).

---

## 1. Production Architecture & Store Selection

Choose your store backend based on workload topology:

| Dimension | Tier 1: `SqliteCoalescedStore` | Tier 2: `PostgresCoalescedStore` |
| :--- | :--- | :--- |
| **Target Workloads** | Local dev, demos, CLI/desktop/edge agents, single-host VMs, `replicas: 1` pod-pinned workers | Multi-replica Kubernetes `Deployment`s, HPA autoscaling, Cloud Run, ECS, shared MCP servers |
| **Compute Topology** | Single writer (`StatefulSet` or `strategy: Recreate` + `ReadWriteOnce` PVC) | Stateless replicas (zero PVCs, `RollingUpdate` safe) |
| **Cross-Replica Security State** | Isolated per local file (no cross-pod sharing) | Shared taints, Chinese Wall locks, single-use `consumed_jtis`, `epoch_watermarks`, `PreCallIntent` leases |
| **Ledger Retention & SIEM** | In-process `RotationConfig`, `ArchiveSink`, `backup_live_state()`, `LedgerTailer` | Database platform: declarative range partitioning, HA backups, WAL CDC / Synced Tables |
| **Guide** | [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) | This guide |

### Hot Security State vs. Cold Audit Ledger

Kest separates responsibilities cleanly between the in-process runtime and the PostgreSQL platform:

- **Kest owns in-process:**
  - Pure-Rust Stage 1A/1B/2 evaluation (`kest-kernel`).
  - Short per-session `SELECT ... FOR UPDATE` row locks executed under `READ COMMITTED` with `psycopg` v3 extended-query pipelining (`conn.pipeline()`, typically `2–3` SQL round-trips per commit for existing non-JTI sessions; `+1` RTT with transaction-scoped `pg_advisory_xact_lock` on unseen `seq = 0` sessions; `+1` RTT when claiming `approval_jti` or `pop_jti`).
  - Atomic single-use `consumed_jtis` claims that commit signed `DENY` audit entries (`APPROVAL_REPLAYED` / `TOKEN_ROLLBACK_DETECTED`) on replay.
  - Two-phase `PreCallIntent` write-ahead leases and reclaimed-lease fencing (`DenialCode.EXECUTION_PERMIT_MISSING`).
  - Monotonic per-agent `epoch_watermarks` (`max_bundle_epoch`, `max_revocation_epoch`) and out-of-band / opportunistic `FOR UPDATE SKIP LOCKED` hot-state pruning (`prune_expired()`).
- **The database / cloud platform owns:**
  - High availability, multi-AZ failover, and point-in-time recovery backups.
  - Declarative range partitioning, cold export, and archival/retention of `ledger_entries`.
  - Streaming committed `ledger_entries` to external immutable SIEM / WORM storage via WAL CDC or Databricks Lakebase Synced Tables. Kest intentionally runs **no** background SIEM polling loop inside PostgreSQL-backed pods so Cloud Run CPU freezes and Lakebase/Neon scale-to-zero work without idle queries.

> **Stateless MCP servers:** Until cross-service MCP `Kest-Approval` / `Kest-Receipt` wire changes ship, multi-replica MCP servers share `PostgresCoalescedStore`, serializing concurrent calls on the same `(agent_id, session_id)` behind a short per-session PostgreSQL row lock.

---

## 2. Install, Provision Schema & Configure Least-Privilege Roles

### Install

```bash
# Lean production container (zero CLI/dev dependencies):
uv add "kest[fastapi,mcp,langgraph,postgres]"
# or standalone:
uv add "kest[postgres]"

# CI, DBA, and incident-response workstations (includes `kest` CLI + PostgreSQL driver):
uv add "kest[cli,postgres]"
```

The `postgres` extra installs `psycopg[binary,pool]>=3.2`. Base `kest` and `kest-runtime` installs remain free of `psycopg`.

### Zero-DDL Provisioning (`kest db schema`)

Runtime pods **never** run DDL and **never** call session-level `SET search_path`. Every SQL query qualifies identifiers explicitly as `{schema}.<table>`. Provision the schema out-of-band using a migration role:

```bash
# Standard schema (9 tables, schema_version = 1)
kest db schema --backend postgres --schema kest | psql "$MIGRATION_DSN"

# High-volume deployments: enable declarative range partitioning on ledger_entries from day one
kest db schema --backend postgres --schema kest --partitioned | psql "$MIGRATION_DSN"
```

| Table (`{schema}.*`) | Primary Key | Role |
| :--- | :--- | :--- |
| `kest_schema_version` | `(singleton_id)` | Version guard checked by `store.initialize()` (`schema_version = 1`). |
| `session_state` | `(agent_id, session_id)` | Live hot session state, taints, COI locks, pinned bundle digest/epoch, `root_hash`. |
| `unpersisted_handoff_heads` | `(agent_id, session_id)` | Chain heads for denied unseen `HandoffIn` attempts. |
| `consumed_jtis` | `(agent_id, kind, jti)` | Single-use `pop` and `approval` replay guards. |
| `epoch_watermarks` | `(agent_id)` | Monotonic `max_bundle_epoch` and `max_revocation_epoch`. |
| `pruned_watermarks` | `(agent_id)` | Monotonic `max_pruned_created_utc` sealing pruned generated session IDs. |
| `inflight_intents` | `(agent_id, entry_id)` | Active two-phase `PreCallIntent` leases (`worker_instance_id`, worst-case taints/zones). |
| `session_tombstones` | `(agent_id, session_id)` | Sealed expired-session markers preventing reuse before TTL expiry. |
| `ledger_entries` | `(created_at_utc, entry_id)` | Append-only signed JWS audit ledger (non-unique indexes `(agent_id, session_id, seq)` and `(session_id, entry_id)`). |

> **Unsigned metadata vs. signed claims:** On `ledger_entries`, `agent_id`, `worker_instance_id`, and `trace_id` are unsigned operational metadata outside `LedgerEntryClaims`. Cryptographic signer identity is proven by `issuer_id` and `kid` inside `jws_compact`.

### 3-Role Least-Privilege Grants

`kest db schema` emits grant and RLS templates inside `--` SQL comments so piping directly into `psql` executes cleanly. Uncomment and apply three separate roles:

```sql
-- 1. Migration role owns schema `kest` and runs DDL above.

-- 2. Runtime role (read/write hot state; append-only on ledger_entries):
GRANT USAGE ON SCHEMA kest TO kest_runtime_role;
GRANT SELECT ON kest.kest_schema_version TO kest_runtime_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    kest.session_state,
    kest.unpersisted_handoff_heads,
    kest.consumed_jtis,
    kest.epoch_watermarks,
    kest.pruned_watermarks,
    kest.inflight_intents,
    kest.session_tombstones
  TO kest_runtime_role;
GRANT SELECT, INSERT ON kest.ledger_entries TO kest_runtime_role;
REVOKE UPDATE, DELETE, TRUNCATE ON kest.ledger_entries FROM kest_runtime_role;

-- 3. Verifier role (read-only audit for `kest verify` and `kest explain`):
GRANT USAGE ON SCHEMA kest TO kest_verifier_role;
GRANT SELECT ON ALL TABLES IN SCHEMA kest TO kest_verifier_role;
```

### Declarative Range Partitioning (`--partitioned`)

PostgreSQL cannot convert a non-partitioned table in place. Passing `--partitioned` creates `ledger_entries` with `PARTITION BY RANGE (created_at_utc)` plus a `ledger_entries_default` catch-all partition so inserts succeed immediately. Add monthly child partitions ahead of time, then detach and export old months cleanly:

```sql
-- Create next month's partition before traffic rolls over (replace epoch bounds):
CREATE TABLE IF NOT EXISTS kest.ledger_entries_2027_01
    PARTITION OF kest.ledger_entries
    FOR VALUES FROM (1798761600) TO (1801440000);

-- Archive and detach an expired partition:
-- Note: PostgreSQL rejects `DETACH PARTITION ... CONCURRENTLY` while a DEFAULT
-- partition (`ledger_entries_default`) exists. Either omit CONCURRENTLY (takes
-- a brief ACCESS EXCLUSIVE lock), or drain/drop `ledger_entries_default` first
-- once future monthly partitions are pre-created ahead of rollover.
ALTER TABLE kest.ledger_entries
    DETACH PARTITION kest.ledger_entries_2026_10;
-- Export kest.ledger_entries_2026_10 to JSONL / WORM storage, then drop when retention allows.
```

After older partitions are detached, pass `--allow-archived-prefix` to `kest verify` and `kest explain` so surviving sessions starting at `seq > 0` verify cleanly.

> **Prefer `runtime.new_session()` IDs:** Generated IDs embed their creation timestamp (`sess-<unix_sec_10d>-<hex32>`), allowing unseen-session checks to bound queries with `created_at_utc >= parsed_created_utc - 300` and prune older partitions. Custom opaque `session_id`s lack embedded timestamps and scan all active partitions on unseen-session probes.

### Optional DB-Enforced Multi-Agent RLS

Agents sharing one `kest_runtime_role` rely on application-level `WHERE agent_id = %s` predicates. When untrusted agents share one schema and need database-enforced isolation, create one DB role per agent and bind Row Level Security (RLS) policies to server-authenticated `current_user` — **never** to client-settable custom GUCs such as `app.kest_agent_id`:

```sql
-- Apply to all 8 agent_id-keyed tables (excludes kest_schema_version):
ALTER TABLE kest.ledger_entries ENABLE ROW LEVEL SECURITY;
CREATE POLICY kest_agent_isolation_ledger_entries ON kest.ledger_entries
    USING (agent_id = current_user) WITH CHECK (agent_id = current_user);

-- MANDATORY on managed PostgreSQL (RDS/Aurora, Lakebase, Supabase, Neon):
-- Non-superuser roles typically cannot hold BYPASSRLS. Without a permissive
-- SELECT policy on all 8 tables, `kest verify` / `kest explain` vacuously read 0 rows.
CREATE POLICY kest_verifier_select_ledger_entries ON kest.ledger_entries
    FOR SELECT TO kest_verifier_role USING (true);
```

`kest db schema --backend postgres` outputs the full commented set of 8 `kest_agent_isolation_<table>` policies and 8 companion `kest_verifier_select_<table>` policies. If DB role names cannot match `agent_id` strings verbatim, maintain a read-only mapping table owned by the migration role:

```sql
CREATE TABLE kest.kest_role_agents (
    db_role TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL UNIQUE
);
```

---

## 3. Configuration, FastAPI Lifespan & Kubernetes `Deployment`

### Constructor Parameters (`PostgresCoalescedStore`)

```python
PostgresCoalescedStore(
    pool,
    *,
    schema: str = "kest",
    agent_id: str | None = None,
    worker_instance_id: str | None = None,  # defaults to "kest-worker"
    session_ttl_seconds: int = 86_400,
    lease_ttl_seconds: int = 30,
    custom_tombstone_ttl_seconds: int = 604_800,
    lock_timeout_ms: int = 2000,
    statement_timeout_ms: int = 5000,
    max_retries: int = 3,
    base_delay_seconds: float = 0.02,
    max_delay_seconds: float = 0.25,
    opportunistic_prune_cooldown_seconds: float | None = 60.0,
    clock_override: Callable[[], int] | None = None,
    telemetry: KestTelemetry | None = None,
    owns_pool: bool = False,
)
```

| Parameter / Factory | Default | Production Guidance |
| :--- | :--- | :--- |
| `from_conninfo(conninfo, ...)` | `min_size=0, max_size=10, max_lifetime=600.0, pool_timeout=5.0, pool_kwargs=None` | Convenience DSN factory (`owns_pool=True`). Enforces `prepare_threshold=None` and `open=False`; rejects overriding reserved pool keys (`conninfo`, `open`, `timeout`, `min_size`, `max_size`, `max_lifetime`). |
| `owns_pool` | `False` (`True` in `from_conninfo`) | Keep `False` when injecting a caller-managed `AsyncConnectionPool` (e.g., IAM/OAuth token refresh) so `store.close()` leaves your pool open. |
| `worker_instance_id` | `None` (resolves to `"kest-worker"`) | Pass pod/revision name (e.g., `os.environ.get("HOSTNAME")`). Explicit constructor values are never overwritten by `KestRuntime.from_bundle`. |
| `lock_timeout_ms` / `statement_timeout_ms` | `2000` / `5000` | Applied per transaction via `set_config(..., true)` (extended-query and pooler safe). |
| `max_retries` / `base_delay_seconds` / `max_delay_seconds` | `3` / `0.02` / `0.25` | Bounded full-jitter retries for SQLSTATEs `23505`, `40001`, and `40P01`. `NeedRetryEvalError` and `KestDeniedError` bypass retries immediately. |
| `opportunistic_prune_cooldown_seconds` | `60.0` (must be `>= 10.0` or `None`) | Runs one bounded `prune_expired()` inline after a committed write once the cooldown elapses. Set `None` when running an external pruning CronJob. |
| `telemetry` | `None` | Pass `KestTelemetry()` directly to `PostgresCoalescedStore`; `KestRuntime.__init__` does not overwrite store telemetry. |

Caller-injected pools also have `conn.prepare_threshold = None` coerced automatically on connection acquire for transaction-mode pooler safety.

### Production FastAPI Service Walkthrough

```python
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Response
from psycopg_pool import AsyncConnectionPool

from kest import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    KestSession,
    KestTelemetry,
    PostgresCoalescedStore,
    SignerConfig,
)

# Pass a caller-owned AsyncConnectionPool (owns_pool=False) for AWS RDS IAM SigV4
# or Databricks Lakebase OAuth token refresh — Kest embeds no cloud SDKs.
# Keep cloud auth helper modules outside `kest audit static --target` (TID251), and
# wrap background pool startup/token-refresh tasks in `internal_io_scope()` under
# `kest audit runtime`.
pool = AsyncConnectionPool(
    conninfo=os.environ["KEST_PG_DSN"],
    min_size=0,                             # Preserves scale-to-zero on Lakebase / Neon
    max_size=10,
    max_lifetime=600.0,
    timeout=5.0,
    open=False,
    kwargs={"prepare_threshold": None},     # Safe behind PgBouncer / Supavisor / RDS Proxy
    # configure=my_async_iam_or_oauth_hook,
)

telemetry = KestTelemetry()
store = PostgresCoalescedStore(
    pool,
    schema="kest",
    agent_id="research-agent",
    worker_instance_id=os.environ.get("HOSTNAME", "research-agent-0"),
    telemetry=telemetry,
    owns_pool=False,
)
# Alternative DSN-only setup (Kest creates and closes the pool with owns_pool=True):
# store = PostgresCoalescedStore.from_conninfo(
#     os.environ["KEST_PG_DSN"], schema="kest", agent_id="research-agent", telemetry=telemetry
# )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    try:
        await pool.open(wait=True)
        # Fail-closed startup check: verifies PostgreSQL >= 14 and kest_schema_version == 1.
        await store.initialize()
        yield
    finally:
        await store.close()   # Marks store closed; does not close caller-owned pool
        await pool.close()


app = FastAPI(lifespan=lifespan)
# Load signed bundle strings and PKCS#8 PEM keys from your secret manager or mounted files.
runtime = KestRuntime.from_bundle(
    trust_bundle_json,
    manifest_jws,
    policy_jws,
    agent_id="research-agent",
    workload_signer=SignerConfig(kid="wl-1", alg="EdDSA", private_pkcs8_pem=wl_pem),
    ledger_signer=SignerConfig(
        kid="ld-1", alg="EdDSA", private_pkcs8_pem=ld_pem, issuer_id="kest-prod"
    ),
    coordinator=CoalescedCommitCoordinator(store),
    telemetry=telemetry,
)


async def dispatch_tool(
    session: KestSession,
    tool_name: str,
    tool_args: dict[str, Any],
    tools: dict[str, Callable[..., bytes]],
) -> str:
    try:
        async with runtime.guard(session, tool_name, tool_args) as permit:
            raw_bytes = tools[tool_name](**tool_args)
            await permit.inspect_response(raw_bytes)
            return raw_bytes.decode("utf-8")
    except KestDeniedError as exc:
        # Log exc.code.value / exc.entry_id internally; return opaque message to the LLM.
        return exc.llm_message


@app.get("/livez")
def livez() -> dict[str, str]:
    # Process liveness ONLY — never query PostgreSQL here.
    return {"status": "ok"}


@app.get("/readyz")
async def readyz(response: Response) -> dict[str, Any]:
    ready = await store.check_readiness()
    if not ready:
        response.status_code = 503
    return {"ready": ready, **store.health_status()}
```

`store.health_status()` is synchronous and always returns 9 keys: `backend`, `initialized`, `closed`, `owns_pool`, `schema`, `agent_id`, `last_prune_at_utc`, `last_error` (scrubbed of `postgres(ql)://` DSN credentials, query tokens, `passfile`, `sslpassword`, `sslkey`, and auth headers), and `pool_stats`.

### Stateless Kubernetes `Deployment`

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: research-agent
spec:
  replicas: 3
  strategy:
    type: RollingUpdate
  selector:
    matchLabels:
      app: research-agent
  template:
    metadata:
      labels:
        app: research-agent
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: agent
          image: registry.example.com/research-agent:2.2.0
          env:
            - name: KEST_PG_DSN
              valueFrom:
                secretKeyRef:
                  name: kest-pg-runtime
                  key: dsn
          livenessProbe:
            httpGet:
              path: /livez
              port: 8080
            periodSeconds: 15
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
            periodSeconds: 10
            failureThreshold: 3
```

---

## 4. Clock Authority, Lease Fencing, Pruning & External SIEM

### Server Timeouts & Clock Authority

Set a database-level idle-in-transaction timeout so PostgreSQL automatically rolls back stalled transactions and releases per-session row locks if a serverless container (such as Cloud Run) freezes mid-transaction:

```sql
ALTER DATABASE kest_prod SET idle_in_transaction_session_timeout = '10s';
```

In production (`clock_override=None`), `KestRuntime` forwards raw `clock=None` to `store.configure_identity(...)`, so `PostgresCoalescedStore` evaluates `clock_timestamp()` **inside PostgreSQL strictly after acquiring the session lock**. All pods still require `±60s` NTP synchronization because `KestRuntime` evaluates JWS `exp`/`not_after` and generates `new_session()` IDs from pod wall clock.

### Cross-Replica Lease Recovery & Late-Worker Fencing

1. Before running a tool, Replica A commits a write-ahead `INTENT` entry and an `inflight_intents` row expiring at `now_utc + lease_ttl_seconds`.
2. If Replica A stalls past `lease_expires_at_utc` (for example, during a Cloud Run CPU freeze), Replica B recovers the expired lease by applying conservative worst-case taints/COI locks and appending an `INDETERMINATE` entry.
3. If Replica A later wakes up and calls `commit_post_response`, its fenced `DELETE ... FROM inflight_intents ... RETURNING entry_id` returns `0` rows (or `session_state` is absent). Replica A rolls back and raises `DenialCode.EXECUTION_PERMIT_MISSING` with **no** extra ledger row, incrementing `kest_lease_reclaimed_late_arrivals_total{store="postgres"}` without incrementing `kest_store_errors_total`.
4. Unrecovered expired peer leases remain included in post-response Chinese Wall conflict checks until recovery runs, preventing concurrent `POST_RESPONSE_ZONE_VIOLATION` races.

### Hot-State Pruning (`prune_expired`)

`PostgresCoalescedStore` never runs inline `lazy_prune()` inside hot authorization transactions and never spawns background timer loops:

- **Default (opportunistic inline):** After a committed `commit_precall_reservation`, `commit_post_response`, or `commit_handoff_or_return`, if `opportunistic_prune_cooldown_seconds` (`60.0s` default) has elapsed, one bounded `prune_expired(batch_size=500)` runs inline via `FOR UPDATE SKIP LOCKED`. Pruning errors are scrubbed and recorded via `kest_store_errors_total{store="postgres"}` without failing the already-committed call (except `EXECUTION_PERMIT_MISSING`, which is re-raised). Idle pods emit zero queries.
- **Dedicated CronJob:** Set `opportunistic_prune_cooldown_seconds=None` on serving pods and run a scheduled job looping until drained:
  ```python
  while True:
      res = await store.prune_expired(batch_size=500)
      if not res.has_more:
          break
  ```
- Expired `session_state` rows (having no unresolved `inflight_intents`, including expired leases awaiting `INDETERMINATE` recovery) move into `session_tombstones` with tiered TTLs (`2 * session_ttl_seconds` for generated IDs; `custom_tombstone_ttl_seconds` default `604_800` for custom IDs) and advance `pruned_watermarks.max_pruned_created_utc` only for generated IDs with `parsed_created_utc <= now_utc`.

### Managed-PostgreSQL Matrix & External SIEM Delegation

| Target | Pooler Mode | Auth / Scale-to-Zero | External SIEM / Archival |
| :--- | :--- | :--- | :--- |
| AWS RDS / Aurora + RDS Proxy | Transaction | IAM SigV4 via injected pool; verify Proxy pinning | WAL CDC / DMS / EventBridge |
| Databricks Lakebase | Built-in pooler | OAuth hook via injected pool; `min_size=0` | Lakebase Synced Tables |
| Supabase (Supavisor) | Transaction | DSN or injected pool | Logical replication / log drain |
| Neon | PgBouncer transaction | DSN or injected pool; `min_size=0` | Logical replication CDC |
| OSS PostgreSQL `14+` + PgBouncer | Transaction | DSN or injected pool | WAL CDC (Debezium / pgoutput) |

If your platform does not use WAL CDC or Synced Tables, poll `WHERE created_at_utc >= watermark - overlap` and deduplicate downstream on `entry_id`.

### OpenTelemetry Metrics & Span Attributes

Attach `telemetry=KestTelemetry()` to both `PostgresCoalescedStore` and `KestRuntime.from_bundle(...)` to emit:

- **Span attribute:** `kest.store_backend="postgres"` on `kest.evaluate` spans.
- **PostgreSQL & lease metrics:** `kest_postgres_pool_wait_duration_ms{store="postgres"}`, `kest_postgres_tx_retries_total{store="postgres",sqlstate}`, `kest_postgres_pruned_rows_total{store="postgres",table}`, `kest_lease_reclaimed_late_arrivals_total{store="postgres"}`, and `kest_store_errors_total{store="postgres"}`.

---

## 5. Common Pitfalls

- **Enabling RLS without `kest_verifier_select_<table>` policies:** Managed PostgreSQL non-superusers lack `BYPASSRLS`, so `kest verify` and `kest explain` silently read `0` rows unless the verifier role has explicit `FOR SELECT TO kest_verifier_role USING (true)` policies on all 8 `agent_id`-keyed tables.
- **Wiring `check_readiness()` to `/livez`:** A transient database failover will restart every healthy pod simultaneously instead of shedding traffic until PostgreSQL recovers. Always keep `/livez` DB-free and wire `check_readiness()` to `/readyz`.
- **Sharing one `PostgresCoalescedStore` instance across multiple `agent_id`s:** `configure_identity()` rejects binding a second distinct `agent_id` with `ValueError`. Instantiate one `PostgresCoalescedStore` per `agent_id` (multiple stores can share the same injected `AsyncConnectionPool`).
- **Using session-level `SET search_path` or prepared statements behind poolers:** Transaction-mode poolers multiplex backend connections across clients. Rely on Kest's `{schema}.<table>` qualification and `prepare_threshold=None`.
- **Using custom opaque `session_id`s on large partitioned tables:** Prefer `runtime.new_session()` so unseen-session probes include `created_at_utc` partition pruning.
- **Putting cloud IAM/OAuth token-refresh helpers inside `kest audit static --target`:** Raw HTTP/cloud SDK imports inside scanned agent tool packages trigger `TID251`. Keep pool auth hooks outside the scanned agent package and wrap background refresh tasks in `internal_io_scope()` under `kest audit runtime`.

---

## Related References

- [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) — Fleet `BundleRing` rolling upgrades, zero-grace `revocation_epoch`, and production checklist.
- [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) — Live `--pg-dsn-env` verification, `REPEATABLE READ READ ONLY` JSONL exports, witness checks, and `completeness_scope`.
- [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) — Single-host `SqliteCoalescedStore`, generation rotation, archival, and async SIEM tailing.
- [Python SDK (`kest_runtime`)](/reference/python-sdk/) — Full `PostgresCoalescedStore`, `PruneResult`, and `KestTelemetry` reference.
- [`kest` CLI Reference](/reference/cli/) — `kest db schema`, `kest verify`, and `kest explain` flags, JSON schemas, and exit codes.
