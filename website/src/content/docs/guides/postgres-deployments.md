---
title: PostgreSQL Stateless Deployments
description: Deploy multi-replica Kest v2.2 agents and MCP servers on PostgreSQL 14+ behind transaction-mode poolers with zero runtime DDL, least-privilege roles, append-only triggers, RLS, lease fencing, SKIP LOCKED pruning, and external CDC/SIEM shipping.
---

`PostgresCoalescedStore` is Kest's **Tier 2 multi-replica stateless store**. It lets horizontally scaled Python agent pods or MCP server replicas share one PostgreSQL `14+` database—with zero PersistentVolumeClaims (PVCs)—behind transaction-mode connection poolers (PgBouncer, Supavisor, RDS Proxy).

> **Quickstart (TL;DR)**
> 1. Install `uv add "kest[postgres]"` (or `uv add "kest[cli,postgres]"` for DBA/CI hosts).
> 2. Provision tables out-of-band via a migration Job: `kest db schema --backend postgres --schema kest | psql "$MIGRATION_DSN"`.
> 3. Apply the 3-role least-privilege grants (migration owner, runtime append-only, verifier read-only) plus optional RLS.
> 4. Instantiate `PostgresCoalescedStore` with a `psycopg_pool.AsyncConnectionPool` (`prepare_threshold=None`) or `from_conninfo(...)`.
> 5. Wrap it in `KestRuntime.from_bundle(..., coordinator=CoalescedCommitCoordinator(store), clock=None)` — keep `clock=None` in production so PostgreSQL `clock_timestamp()` remains authoritative.

> **Deciding between backends?** See [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/) for the decision flowchart, shared coalesced-store guarantees, and migration checklist. For local development, CLI/edge agents, or `replicas: 1` PVC-pinned workers, use [`SqliteCoalescedStore`](/guides/sqlite-ledger-operations/).

---

## 1. How `PostgresCoalescedStore` Works

`PostgresCoalescedStore` runs **zero DDL** (data definition language) at runtime and never sets session-level `search_path`. Every SQL query qualifies tables explicitly as `{schema}.<table>` and runs under `READ COMMITTED` with `psycopg` v3 extended-query pipelining (`conn.pipeline()`).

```text
  Stateless Replicas (Pod A, Pod B, Pod C)
        │  • Short tx via PgBouncer / Supavisor / RDS Proxy (prepare_threshold = None)
        │  • set_config('lock_timeout', ..., true) & set_config('statement_timeout', ..., true)
        ▼
  PostgreSQL 14+ ({schema}.*)
        ├── Lock order: pg_advisory_xact_lock (unseen seq=0 only) → SELECT ... FOR UPDATE
        ├── Time authority: clock_timestamp() strictly post-lock
        ├── Retries: bounded full-jitter for 40001 / 40P01 ONLY (never 23505)
        ├── Hot state: session_state, inflight_intents, consumed_jtis, epoch_watermarks,
        │              pruned_watermarks, session_tombstones, unpersisted_handoff_heads
        └── Append-only audit log: ledger_entries (PK: created_at_utc, entry_id)
              └── Platform owns: partitioning, HA/PITR backups, WAL CDC / Synced Tables
```

*Glossary:* **PITR** = point-in-time recovery; **WAL CDC** = Write-Ahead Log change data capture.

### Schema & Built-in Integrity Guards

Typical commits take **2 pipelined SQL round-trips (RTTs) inside `BEGIN`/`COMMIT`** for existing non-JTI (JWT ID) sessions (`+1` RTT for `_fetch_unseen_bundle` with transaction-scoped injective length-prefixed `pg_advisory_xact_lock` on unseen `seq = 0` sessions; `+1` RTT for `claim_jti` when claiming `approval_jti` or `pop_jti`; `+1` RTT for `delete_jti` on conflict; and `+1` RTT for `has_entry` on cross-branch `HandoffIn`).

| Table (`{schema}.*`) | Primary Key | Role & Guards |
| :--- | :--- | :--- |
| `kest_schema_version` | `(singleton_id = 1)` | Version guard verified by `initialize()` and `check_readiness()` (`schema_version = 1`). |
| `session_state` | `(agent_id, session_id)` | Live hot session state, taints, Conflict of Interest (COI) locks, pinned bundle digest/epoch, `root_hash`, `CHECK (>= 0)` bounds. |
| `unpersisted_handoff_heads` | `(agent_id, session_id)` | Chain heads for denied unseen `HandoffIn` attempts (`next_seq >= 0`). |
| `consumed_jtis` | `(agent_id, kind, jti)` | Single-use `pop` and `approval` replay guards (`CHECK (kind IN ('pop', 'approval'))`). |
| `epoch_watermarks` | `(agent_id)` | Monotonic `max_bundle_epoch`, `max_revocation_epoch`, and `updated_at_utc` (`CHECK (>= 0)`). |
| `pruned_watermarks` | `(agent_id)` | Monotonic `max_pruned_created_utc` sealing pruned generated session IDs (`CHECK (>= 0)`). |
| `inflight_intents` | `(agent_id, entry_id)` | Active two-phase `PreCallIntent` leases (`worker_instance_id`, worst-case taints/zones). |
| `session_tombstones` | `(agent_id, session_id)` | Sealed expired-session markers (monotonic `expires_at_utc`, preserves `sealed_at_utc` on shorter conflicts). |
| `ledger_entries` | `(created_at_utc, entry_id)` | Append-only signed JWS audit ledger (`CHECK (seq >= 0)`; non-unique `(agent_id, session_id, seq)` and `(session_id, entry_id)` indexes). |

> **Unsigned metadata vs. signed claims:** On `ledger_entries`, `agent_id`, `worker_instance_id`, and `trace_id` are unsigned operational metadata outside `LedgerEntryClaims`. Cryptographic signer identity is proven by `issuer_id` and `kid` inside `jws_compact`.

### Why `23505` Does Not Retry

Because `ledger_entries` uses the partition-compatible composite PK `(created_at_utc, entry_id)`, retrying a unique violation (`23505`) after re-reading `clock_timestamp()` could silently insert a duplicate `entry_id` row across a Unix-second boundary. `PostgresCoalescedStore` retries **only** transient contention SQLSTATEs `40001` (serialization failure) and `40P01` (deadlock detected).

---

## 2. Installation, Provisioning & Durability Setup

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

Provision the schema out-of-band using a migration role (idempotent):

```bash
# Standard schema (9 tables, schema_version = 1)
kest db schema --backend postgres --schema kest | psql "$MIGRATION_DSN"

# High-volume deployments: enable declarative range partitioning on ledger_entries from day one
kest db schema --backend postgres --schema kest --partitioned | psql "$MIGRATION_DSN"
```

### 3-Role Least-Privilege Grants & Append-Only Triggers

`kest db schema` emits grant and Row Level Security (RLS) templates inside `--` SQL comments so piping directly into `psql` executes cleanly. Apply three separate roles:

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
-- Do NOT grant direct UPDATE/DELETE/TRUNCATE on child partitions to kest_runtime_role.

-- 3. Verifier role (read-only audit for `kest verify` and `kest explain`):
GRANT USAGE ON SCHEMA kest TO kest_verifier_role;
GRANT SELECT ON ALL TABLES IN SCHEMA kest TO kest_verifier_role;
-- Run AS the migration role that creates future tables/partitions:
ALTER DEFAULT PRIVILEGES IN SCHEMA kest GRANT SELECT ON TABLES TO kest_verifier_role;
```

> **Defense-in-depth append-only triggers:** `kest db schema` installs `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers calling `kest.ledger_entries_append_only_fn()` (`SECURITY INVOKER`, zero catalog lookups) so accidental or single-role mutations also raise `ledger_entries is append-only`. Table owners and superusers can still bypass triggers via `DETACH PARTITION`, `DROP TABLE`, `ALTER TABLE ... DISABLE TRIGGER`, `DROP TRIGGER`, `CREATE OR REPLACE FUNCTION`, or `session_replication_role = 'replica'`, so external immutable log shipping remains mandatory for privileged-rollback defense.

### Declarative Range Partitioning (`--partitioned`)

PostgreSQL cannot convert a non-partitioned table in place. Passing `--partitioned` creates `ledger_entries` with `PARTITION BY RANGE (created_at_utc)` plus a `ledger_entries_default` catch-all partition (with its own `ledger_entries_default_no_truncate` trigger). PostgreSQL 14+ clones row-level `BEFORE UPDATE OR DELETE` triggers to child partitions, **not** statement-level `BEFORE TRUNCATE` triggers—attach one to every new monthly partition:

```sql
-- Create next month's partition ahead of rollover (replace epoch bounds):
CREATE TABLE IF NOT EXISTS kest.ledger_entries_2027_01
    PARTITION OF kest.ledger_entries
    FOR VALUES FROM (1798761600) TO (1801440000);
CREATE OR REPLACE TRIGGER ledger_entries_2027_01_no_truncate
    BEFORE TRUNCATE ON kest.ledger_entries_2027_01
    FOR EACH STATEMENT
    EXECUTE FUNCTION kest.ledger_entries_append_only_fn();

-- Detach and archive an expired partition:
-- Note: PostgreSQL rejects `DETACH PARTITION ... CONCURRENTLY` while a DEFAULT
-- partition exists. Omit CONCURRENTLY (brief ACCESS EXCLUSIVE lock), or drain/drop
-- `ledger_entries_default` first once future partitions are pre-created.
ALTER TABLE kest.ledger_entries
    DETACH PARTITION kest.ledger_entries_2026_10;
```

> **Prefer `runtime.new_session()` IDs:** Generated IDs embed their creation timestamp (`sess-<unix_sec_10d>-<hex32>`), allowing unseen-session checks to bound queries with `created_at_utc >= parsed_created_utc - 300` and prune older partitions. Custom opaque `session_id`s scan all active partitions on unseen-session probes.

### Optional DB-Enforced Multi-Agent RLS

When untrusted agents share one schema and need database-enforced isolation, create one DB role per agent and bind RLS policies to server-authenticated `current_user`—**never** to client-settable custom grand unified configuration (GUC) parameters such as `app.kest_agent_id`:

```sql
-- Apply to all 8 agent_id-keyed tables (excludes kest_schema_version):
ALTER TABLE kest.ledger_entries ENABLE ROW LEVEL SECURITY;
CREATE POLICY kest_agent_isolation_ledger_entries ON kest.ledger_entries
    USING (agent_id = current_user) WITH CHECK (agent_id = current_user);

-- MANDATORY on managed PostgreSQL (RDS/Aurora, Lakebase, Supabase, Neon):
-- Non-superuser roles lack BYPASSRLS (privilege that skips RLS policies).
-- Without a permissive SELECT policy on all 8 tables, `kest verify` / `kest explain`
-- vacuously read 0 rows.
CREATE POLICY kest_verifier_select_ledger_entries ON kest.ledger_entries
    FOR SELECT TO kest_verifier_role USING (true);
```

`kest db schema --backend postgres` emits all 8 `kest_agent_isolation_<table>` policies and 8 companion `kest_verifier_select_<table>` policies. If DB role names cannot match `agent_id` strings verbatim, maintain a read-only mapping table owned by the migration role (`kest.kest_role_agents(db_role PRIMARY KEY, agent_id UNIQUE)`).

### Server Timeout

Prevent stalled or CPU-frozen serverless containers from holding per-session row locks indefinitely:

```sql
ALTER DATABASE kest_prod SET idle_in_transaction_session_timeout = '10s';
```

---

## 3. Configuration & Production Wiring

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
| `from_conninfo(conninfo, ...)` | `min_size=0, max_size=10, max_lifetime=600.0, pool_timeout=5.0, pool_kwargs=None` | Convenience data source name (DSN) factory (`owns_pool=True`). Enforces `prepare_threshold=None` and `open=False`; rejects overriding reserved pool keys (`conninfo`, `open`, `timeout`, `min_size`, `max_size`, `max_lifetime`). |
| `owns_pool` | `False` (`True` in `from_conninfo`) | Keep `False` when injecting a caller-managed `AsyncConnectionPool` (e.g., IAM/OAuth token refresh) so `store.close()` leaves your pool open. |
| `worker_instance_id` | `None` (`"kest-worker"`) | Pass pod/revision name (e.g., `os.environ.get("HOSTNAME")`). Explicit constructor values are never overwritten by `KestRuntime.from_bundle(...)`. |
| `session_ttl_seconds` / `lease_ttl_seconds` | `86_400` / `30` | Must be positive integers (rejects `bool` and `<= 0`). |
| `custom_tombstone_ttl_seconds` | `604_800` | Tombstone retention for custom (non-`sess-<ts>-<hex>`) session IDs. |
| `lock_timeout_ms` / `statement_timeout_ms` | `2000` / `5000` | Applied per transaction via `set_config(..., true)` (extended-query and pooler safe). |
| `max_retries` / `base_delay_seconds` / `max_delay_seconds` | `3` / `0.02` / `0.25` | Bounded full-jitter retries for transient contention SQLSTATEs `40001` and `40P01`. Unique violations (`23505`), `NeedRetryEvalError`, and `KestDeniedError` fail fast without retry. |
| `opportunistic_prune_cooldown_seconds` | `60.0` (`>= 10.0` or `None`) | Runs one bounded `prune_expired(batch_size=500)` inline after a committed write once the cooldown elapses. Set `None` when using a CronJob. |
| `clock_override` | `None` | Keep `None` in production so transactions anchor to post-lock PostgreSQL `clock_timestamp()`. **Warning:** passing `clock=` to `KestRuntime.from_bundle(...)` silently sets `_clock_override` and disables `clock_timestamp()` whenever `clock_override=None` (`runtime.py:119-123`, `postgres_store.py:623-624`). |
| `telemetry` | `None` | Pass `KestTelemetry()` directly to `PostgresCoalescedStore`; `KestRuntime.__init__` does not overwrite store telemetry. |

Caller-injected pools also have `conn.prepare_threshold = None` coerced automatically on connection acquire for transaction-mode pooler safety.

> **Do not pass `clock=` in production PostgreSQL deployments:** `KestRuntime.__init__` forwards `clock=` to `store.configure_identity(...)`, which silently assigns `_clock_override = clock` when `clock_override=None` (`packages/kest-runtime/src/kest_runtime/runtime.py:119-123`, `packages/kest-runtime/src/kest_runtime/stores/postgres_store.py:623-624`). That disables PostgreSQL `clock_timestamp()` across all transactions. Leave both `clock_override=None` and `clock=None` in production.

### Production FastAPI Service Walkthrough

```python
import inspect
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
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

# Placeholder values loaded from your secret manager / config at startup:
#   trust_bundle_json: str, manifest_jws: str, policy_jws: str,
#   wl_pem: str, ld_pem: str

# Inject a caller-owned pool (owns_pool=False) for AWS RDS IAM SigV4 (Identity and
# Access Management Signature Version 4) or Databricks Lakebase OAuth token hooks—
# Kest embeds no cloud SDKs. Keep auth hooks outside `kest audit static --target`
# (TID251), and avoid running background refresh I/O inside `kest audit runtime` tests
# (do not import private `kest_runtime._internal_io`).


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Read KEST_PG_DSN inside lifespan so importing the module never raises KeyError.
    dsn = os.environ["KEST_PG_DSN"]
    pool = AsyncConnectionPool(
        conninfo=dsn,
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
    # Alternative DSN-only setup (Kest opens and closes the pool with owns_pool=True):
    # store = PostgresCoalescedStore.from_conninfo(
    #     dsn, schema="kest", agent_id="research-agent", telemetry=telemetry
    # )
    app.state.store = store
    app.state.runtime = KestRuntime.from_bundle(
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
        # Keep clock=None in production so PostgreSQL clock_timestamp() stays authoritative.
    )
    try:
        await pool.open(wait=True)
        # Fail-closed startup check: verifies PostgreSQL >= 14 and kest_schema_version == 1.
        await store.initialize()
        yield
    finally:
        await store.close(timeout_seconds=10.0)  # Leaves caller-owned pool open
        await pool.close()


app = FastAPI(lifespan=lifespan)


async def dispatch_tool(
    runtime: KestRuntime,
    session: KestSession,
    tool_name: str,
    tool_args: dict[str, Any],
    tools: dict[str, Callable[..., Any]],
) -> str:
    try:
        async with runtime.guard(session, tool_name, tool_args) as permit:
            # Assumes sync handlers returning bytes; await async handlers if needed.
            result = tools[tool_name](**tool_args)
            raw_bytes: bytes = await result if inspect.isawaitable(result) else result
            await permit.inspect_response(raw_bytes)
            return raw_bytes.decode("utf-8")
    except KestDeniedError as exc:
        # Log exc.code.value / exc.entry_id internally; return opaque message to the LLM.
        return exc.llm_message


@app.get("/livez")
def livez() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz(request: Request, response: Response) -> dict[str, Any]:
    store: PostgresCoalescedStore = request.app.state.store
    ready = await store.check_readiness()
    if not ready:
        response.status_code = 503
    return {"ready": ready, **store.health_status()}
```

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

## 4. Health Probes (`/livez` vs. `/readyz`), Shutdown & Observability

Keep `/livez` DB-free so a transient database failover sheds traffic via `/readyz` instead of restarting every pod simultaneously.

- **`await store.check_readiness()`** returns `False` immediately before `initialize()` or while closing/closed; otherwise it executes a lightweight `kest_schema_version` query and scrubs any error into `last_error` (re-raising `KestDeniedError` if encountered).
- **`await store.close(timeout_seconds=10.0)`** blocks new operations immediately (`_closing = True`), closes the pool only when `owns_pool=True`, and leaves `closed=False` if closing times out or is cancelled so callers can retry instead of leaking the pool.

### `health_status()` Keys (9 Keys)

`store.health_status()` is synchronous and always returns 9 keys:

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `backend` | `"postgres"` | Store backend identifier. |
| `initialized` | `bool` | `True` after `initialize()` validates server version and `kest_schema_version == 1`. |
| `closed` | `bool` | `True` only after `close()` completes cleanly. |
| `owns_pool` | `bool` | Whether `close()` closes the underlying `AsyncConnectionPool`. |
| `schema` | `str` | Configured PostgreSQL schema name. |
| `agent_id` | `str \| None` | Bound single-tenant `agent_id`. |
| `last_prune_at_utc` | `int \| None` | Unix timestamp of the last completed `prune_expired()`. |
| `last_error` | `str \| None` | Most recent error scrubbed of `postgres(ql)://` DSN credentials, query tokens, `passfile`, `sslpassword`, `sslkey`, and auth headers. |
| `pool_stats` | `dict[str, Any]` | Snapshot from `pool.get_stats()` when exposed by the pool. |

- **OpenTelemetry (OTel) metrics** (pass the same `KestTelemetry()` instance to both `PostgresCoalescedStore` and `KestRuntime.from_bundle(...)`; `CoalescedCommitCoordinator` emits the `kest.store_backend="postgres"` span attribute and `kest_lease_reclaimed_late_arrivals_total` via runtime telemetry):
  - `kest_postgres_pool_wait_duration_ms{store="postgres"}`
  - `kest_postgres_tx_retries_total{store="postgres",sqlstate}`
  - `kest_postgres_pruned_rows_total{store="postgres",table}`
  - `kest_lease_reclaimed_late_arrivals_total{store="postgres"}` (runtime telemetry; does not increment `kest_store_errors_total`)
  - `kest_store_errors_total{store="postgres"}`

---

## 5. Maintenance: Pruning, Lease Recovery & Platform SIEM

### Hot-State Pruning (`prune_expired`)

`PostgresCoalescedStore` never runs inline `lazy_prune()` inside hot authorization transactions and spawns zero background timer loops:

- **Default (opportunistic inline):** After a committed write, if `opportunistic_prune_cooldown_seconds` (`60.0s` default) has elapsed, one bounded `prune_expired(batch_size=500)` runs via `FOR UPDATE SKIP LOCKED`. Pruning errors are scrubbed and recorded via `kest_store_errors_total{store="postgres"}` without failing the already-committed call (except `EXECUTION_PERMIT_MISSING`, which is re-raised). Idle pods emit zero queries.
- **Dedicated CronJob:** Set `opportunistic_prune_cooldown_seconds=None` on serving pods and loop until drained:
  ```python
  while True:
      res = await store.prune_expired(batch_size=500)
      if not res.has_more:
          break
  ```

Expired `session_state` rows (with zero unresolved `inflight_intents`) move into `session_tombstones` using tiered TTLs (`2 * session_ttl_seconds` for generated IDs; `custom_tombstone_ttl_seconds` for custom IDs) and advance `pruned_watermarks.max_pruned_created_utc` only when `parsed_created_utc <= now_utc`.

### Clock Authority & Cross-Replica Lease Recovery

- In production (`clock_override=None`), every store transaction evaluates `clock_timestamp()` **strictly after acquiring the session lock**. Keep pod NTP synchronized within `±60s` because `KestRuntime` evaluates JWS `exp`/`not_after` and generates `new_session()` IDs from pod wall clock.
- If Replica A freezes past `lease_expires_at_utc`, Replica B reclaims the lease with conservative worst-case taints/COI locks and appends `INDETERMINATE`. When Replica A wakes up and calls `commit_post_response`, its fenced `DELETE FROM inflight_intents ... RETURNING entry_id` returns `0` rows, rolling back and raising `EXECUTION_PERMIT_MISSING` with no extra ledger row. Unrecovered expired peer leases stay included in post-response Chinese Wall checks until recovery runs.

### Managed-PostgreSQL Matrix & External SIEM Delegation

| Target | Pooler Mode | Auth / Scale-to-Zero | External SIEM / Archival |
| :--- | :--- | :--- | :--- |
| AWS RDS / Aurora + RDS Proxy | Transaction | IAM SigV4 via injected pool; verify Proxy pinning | WAL CDC / DMS / EventBridge |
| Databricks Lakebase | Built-in pooler | OAuth hook via injected pool; `min_size=0` | Lakebase Synced Tables |
| Supabase (Supavisor) | Transaction | DSN or injected pool | Logical replication / log drain |
| Neon | PgBouncer transaction | DSN or injected pool; `min_size=0` | Logical replication CDC |
| OSS PostgreSQL `14+` + PgBouncer | Transaction | DSN or injected pool | WAL CDC (Debezium / pgoutput) |

If your platform does not use WAL CDC or Synced Tables, poll `WHERE created_at_utc >= watermark - overlap` and deduplicate downstream on `entry_id`.

---

## 6. Verification & Forensics (`kest verify` & `kest explain`)

Verify directly against a read-only `kest_verifier_role` DSN (runs in a single `REPEATABLE READ READ ONLY` transaction with `prepare_threshold=None`) or offline from consistent JSONL exports:

```bash
# Direct read-only PostgreSQL verification
kest verify \
  --pg-dsn-env KEST_VERIFIER_DSN \
  --schema kest \
  --trust-bundle ./trust_bundle.json \
  --json

# After detaching older partitions
kest verify \
  --pg-dsn-env KEST_VERIFIER_DSN \
  --schema kest \
  --trust-bundle ./trust_bundle.json \
  --allow-archived-prefix \
  --json

# Disambiguate agent_id when multiple agents share a session_id after handoff_in
kest explain \
  --pg-dsn-env KEST_VERIFIER_DSN \
  --schema kest \
  --agent-id research-agent \
  --session-id sess-1797656920-a1b2c3... \
  --trust-bundle ./trust_bundle.json \
  --json
```

See [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) for the single-transaction `psql` JSONL export snippet, `--witness-pg-dsn-env` / `--witness-jsonl` cross-mode checks, and `completeness_scope: "active_heads_checked"` details.

---

## 7. Common Pitfalls & Related References

- **Forgetting `BEFORE TRUNCATE` on new monthly partitions:** PostgreSQL 14+ does not clone statement-level `TRUNCATE` triggers from the parent `ledger_entries` table. Attach one to every new partition you create.
- **Enabling RLS without `kest_verifier_select_<table>` policies:** Managed PostgreSQL non-superusers lack `BYPASSRLS`, so `kest verify` and `kest explain` silently read `0` rows without explicit `FOR SELECT TO kest_verifier_role USING (true)` policies on all 8 `agent_id`-keyed tables.
- **Wiring `check_readiness()` to `/livez`:** A transient database failover will restart every healthy pod simultaneously. Keep `/livez` DB-free.
- **Sharing one `PostgresCoalescedStore` instance across multiple `agent_id`s:** `configure_identity()` rejects binding a second `agent_id` with `ValueError`. Separate agents instantiate one store per `agent_id` (they may share one injected `AsyncConnectionPool`). By contrast, an in-process child subagent sharing the parent's `PostgresCoalescedStore`/partition must pass `bind_store_identity=False` to `KestRuntime.from_bundle(...)` (see `examples/end-to-end/postgres-workbench/app.py`).
- **Using session-level `SET search_path` or prepared statements behind poolers:** Transaction-mode poolers multiplex backend connections. Rely on Kest's `{schema}.<table>` qualification and `prepare_threshold=None`.
- **Using custom opaque `session_id`s on large partitioned tables:** Prefer `runtime.new_session()` so unseen-session probes prune old partitions via `created_at_utc`.
- **Putting cloud IAM/OAuth token-refresh helpers inside `kest audit static --target`:** Raw HTTP/cloud SDK imports trigger `TID251`. Keep pool auth hooks outside scanned agent packages, and keep background refresh I/O out of `kest audit runtime` tests—do **not** import private `kest_runtime._internal_io` (banned by `TID251`).

### Related References

- [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/) — Decision flowchart, shared guarantees, and SQLite → PostgreSQL migration path.
- [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) — Single-host `SqliteCoalescedStore`, generation rotation, archival, and async SIEM tailing.
- [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) — Fleet `BundleRing` rolling upgrades and zero-grace `revocation_epoch`.
- [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) — JSONL snapshot exports, witness checks, and `completeness_scope`.
- [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/) — Live interactive workbench with Docker PostgreSQL 17, `deepagents`, and `open-websearch@2.2.0` MCP.
- [Python SDK (`kest_runtime`)](/reference/python-sdk/) · [`kest` CLI Reference](/reference/cli/)
