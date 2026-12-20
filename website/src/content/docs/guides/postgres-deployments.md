---
title: PostgreSQL Stateless Deployments
description: Deploy multi-replica Kest v2.2 agents and MCP servers on PostgreSQL 14+ behind transaction-mode poolers with least-privilege roles and external CDC/SIEM shipping.
---

`PostgresCoalescedStore` lets multiple stateless Python agent or MCP server replicas share one PostgreSQL `14+` database without a `StatefulSet` or local persistent volume. `SqliteCoalescedStore` remains recommended for local development, demos, CLI agents, and single-host services.

## Install

```bash
uv add "kest[postgres]"
# or directly:
uv add "kest-runtime[postgres]" "kest-devtools[postgres]"
```

The `postgres` extra installs `psycopg[binary,pool]>=3.2`. Base installs remain free of `psycopg`.

## Provisioning & Least-Privilege Roles (Zero DDL at Runtime)

Runtime pods never execute DDL or `SET search_path`. Provision the schema out-of-band using a migration role:

```bash
kest db schema --backend postgres --schema kest | psql "$MIGRATION_DSN"

# For high-volume deployments, enable declarative range partitioning from day one:
kest db schema --backend postgres --schema kest --partitioned | psql "$MIGRATION_DSN"
```

The generated SQL emits commented grant and RLS templates so piping directly into `psql` never fails on placeholder role names. Uncomment and apply three distinct roles:

1. **Migration role** owns the schema and executes DDL.
2. **Runtime role** receives `SELECT` on `kest_schema_version`, `SELECT, INSERT, UPDATE, DELETE` on hot mutable tables, and `SELECT, INSERT` only (`REVOKE UPDATE, DELETE, TRUNCATE`) on `ledger_entries`.
3. **Verifier role** receives `SELECT` only across all tables for `kest verify` and `kest explain`.

### Optional DB-Enforced Multi-Agent RLS

When untrusted agents share one schema, bind PostgreSQL Row Level Security policies to server-authenticated `current_user` — never to client-settable custom GUCs such as `app.kest_agent_id`:

```sql
ALTER TABLE kest.ledger_entries ENABLE ROW LEVEL SECURITY;
CREATE POLICY kest_agent_isolation_ledger_entries ON kest.ledger_entries
    USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
```

For role-to-agent indirection without naming roles identically to `agent_id`, maintain a read-only mapping table owned by the migration role:

```sql
CREATE TABLE kest.kest_role_agents (
    db_role TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL UNIQUE
);
```

## Pool Injection for Managed Cloud IAM / OAuth

Kest embeds no cloud SDKs. Pass a caller-owned `psycopg_pool.AsyncConnectionPool` with `owns_pool=False` so `await store.close()` leaves your pool open:

```python
from psycopg_pool import AsyncConnectionPool
from kest import PostgresCoalescedStore, KestTelemetry

pool = AsyncConnectionPool(
    conninfo=dsn,
    min_size=0,           # Preserves scale-to-zero on Lakebase / Neon
    max_size=10,
    max_lifetime=600.0,
    open=False,
    kwargs={"prepare_threshold": None},  # Transaction-mode pooler safe
    # configure=my_async_iam_or_oauth_hook,
)
await pool.open(wait=True)

store = PostgresCoalescedStore(
    pool,
    schema="kest",
    agent_id="research-agent",
    telemetry=KestTelemetry(),
    owns_pool=False,
)
await store.initialize()
```

For AWS RDS/Aurora IAM SigV4 or Databricks Lakebase OAuth, refresh short-lived credentials inside your pool's async connection hook. Under `kest audit runtime`, wrap any background pool startup or token-refresh task in `internal_io_scope()`.

## Recommended Server Settings & Scale-to-Zero

Set a database-level idle-in-transaction timeout to release per-session row locks if a serverless container (such as Cloud Run) freezes mid-transaction:

```sql
ALTER DATABASE kest_prod SET idle_in_transaction_session_timeout = '10s';
```

All pods must maintain NTP clock synchronization within `±60s` for `bundle.evaluate()` and generated `session_id` timestamps. Store TTLs, leases, JTI expiries, and pruning anchor to PostgreSQL `clock_timestamp()` once per transaction.

## Compatibility Matrix

| Target | Pooler Mode | Auth / Scale-to-Zero | External SIEM / Archival |
| :--- | :--- | :--- | :--- |
| AWS RDS / Aurora + RDS Proxy | Transaction | IAM SigV4 via injected pool; verify Proxy pinning | WAL CDC / DMS / EventBridge |
| Databricks Lakebase | Built-in pooler | OAuth hook via injected pool; `min_size=0` | Lakebase Synced Tables |
| Supabase (Supavisor) | Transaction | DSN or injected pool | Logical replication / log drain |
| Neon | PgBouncer transaction | DSN or injected pool; `min_size=0` | Logical replication CDC |
| OSS PostgreSQL `14+` + PgBouncer | Transaction | DSN or injected pool | WAL CDC (Debezium / pgoutput) |

## Auditing & Pruning

Hot state prunes opportunistically after committed writes (default `opportunistic_prune_cooldown_seconds=60.0`) via atomic `FOR UPDATE SKIP LOCKED` batches, emitting zero queries when idle. Disable opportunistic pruning (`None`) when running an external CronJob calling `await store.prune_expired(batch_size=500)`.

Use `store.check_readiness()` for Kubernetes readiness probes and monitor `kest_postgres_pool_wait_duration_ms`, `kest_postgres_tx_retries_total`, `kest_postgres_pruned_rows_total`, and `kest_lease_reclaimed_late_arrivals_total`.

See [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) for live `--pg-dsn-env` verification, `psql` snapshot JSONL exports, and `completeness_scope`.
