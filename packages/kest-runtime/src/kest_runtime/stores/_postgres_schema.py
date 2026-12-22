from __future__ import annotations

import re

POSTGRES_SCHEMA_VERSION = 1

_PG_SCHEMA_NAME_RE = re.compile(r"\A[a-z_][a-z0-9_]{0,62}\Z")


def validate_pg_schema_name(schema: str) -> str:
    """Validate a PostgreSQL schema identifier against ``\\A[a-z_][a-z0-9_]{0,62}\\Z``."""
    if not isinstance(schema, str) or _PG_SCHEMA_NAME_RE.fullmatch(schema) is None:
        raise ValueError(
            f"Invalid PostgreSQL schema name {schema!r}: must match ^[a-z_][a-z0-9_]{{0,62}}$"
        )
    return schema


_LEDGER_PARTITIONED_TEMPLATE = """CREATE TABLE IF NOT EXISTS __SCHEMA__.ledger_entries (
    created_at_utc BIGINT NOT NULL,
    entry_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    worker_instance_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 0),
    parent_hashes_json TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    denial_code TEXT,
    entry_sha256 TEXT NOT NULL,
    jws_compact TEXT NOT NULL,
    trace_id TEXT,
    PRIMARY KEY (created_at_utc, entry_id)
) PARTITION BY RANGE (created_at_utc);

CREATE TABLE IF NOT EXISTS __SCHEMA__.ledger_entries_default
    PARTITION OF __SCHEMA__.ledger_entries DEFAULT;

-- PostgreSQL 14+ does NOT clone statement-level BEFORE TRUNCATE triggers to
-- child partitions, so attach ledger_entries_no_truncate to each partition:
CREATE OR REPLACE TRIGGER ledger_entries_default_no_truncate
    BEFORE TRUNCATE ON __SCHEMA__.ledger_entries_default
    FOR EACH STATEMENT
    EXECUTE FUNCTION __SCHEMA__.ledger_entries_append_only_fn();

-- Example monthly partition (replace epoch bounds as needed; also attach BEFORE TRUNCATE):
-- CREATE TABLE IF NOT EXISTS __SCHEMA__.ledger_entries_2027_01
--     PARTITION OF __SCHEMA__.ledger_entries
--     FOR VALUES FROM (1798761600) TO (1801440000);
-- CREATE OR REPLACE TRIGGER ledger_entries_2027_01_no_truncate
--     BEFORE TRUNCATE ON __SCHEMA__.ledger_entries_2027_01
--     FOR EACH STATEMENT
--     EXECUTE FUNCTION __SCHEMA__.ledger_entries_append_only_fn();"""

_LEDGER_PLAIN_TEMPLATE = """CREATE TABLE IF NOT EXISTS __SCHEMA__.ledger_entries (
    created_at_utc BIGINT NOT NULL,
    entry_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    worker_instance_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 0),
    parent_hashes_json TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    denial_code TEXT,
    entry_sha256 TEXT NOT NULL,
    jws_compact TEXT NOT NULL,
    trace_id TEXT,
    PRIMARY KEY (created_at_utc, entry_id)
);"""

_SCHEMA_SQL_TEMPLATE = """-- Kest v2.2 PostgreSQL Coalesced Store Schema (version __SCHEMA_VERSION__)
-- Target: PostgreSQL 14+ (run as the migration role, never from runtime pods).

CREATE SCHEMA IF NOT EXISTS __SCHEMA__;

CREATE TABLE IF NOT EXISTS __SCHEMA__.kest_schema_version (
    singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    applied_at_utc BIGINT NOT NULL CHECK (applied_at_utc >= 0)
);

INSERT INTO __SCHEMA__.kest_schema_version (singleton_id, schema_version, applied_at_utc)
VALUES (1, __SCHEMA_VERSION__, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT)
ON CONFLICT (singleton_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS __SCHEMA__.session_state (
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    state_version BIGINT NOT NULL CHECK (state_version >= 0),
    next_seq BIGINT NOT NULL CHECK (next_seq >= 0),
    tip_hash TEXT NOT NULL,
    pinned_manifest_digest TEXT NOT NULL,
    pinned_policy_digest TEXT NOT NULL,
    pinned_bundle_epoch BIGINT NOT NULL CHECK (pinned_bundle_epoch >= 0),
    scope_taints_json TEXT NOT NULL,
    scope_parents_json TEXT NOT NULL,
    scope_limits_json TEXT NOT NULL,
    coi_locks_json TEXT NOT NULL,
    observed_zones_json TEXT NOT NULL,
    is_locked BOOLEAN NOT NULL DEFAULT FALSE,
    quarantined_returns BIGINT NOT NULL DEFAULT 0 CHECK (quarantined_returns >= 0),
    quarantined_return_bytes BIGINT NOT NULL DEFAULT 0 CHECK (quarantined_return_bytes >= 0),
    expires_at_utc BIGINT NOT NULL,
    root_hash TEXT,
    PRIMARY KEY (agent_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_session_state_agent_expires
    ON __SCHEMA__.session_state (agent_id, expires_at_utc);

CREATE TABLE IF NOT EXISTS __SCHEMA__.unpersisted_handoff_heads (
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    next_seq BIGINT NOT NULL CHECK (next_seq >= 0),
    tip_hash TEXT NOT NULL,
    expires_at_utc BIGINT NOT NULL,
    PRIMARY KEY (agent_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_unpersisted_handoff_agent_expires
    ON __SCHEMA__.unpersisted_handoff_heads (agent_id, expires_at_utc);

CREATE TABLE IF NOT EXISTS __SCHEMA__.consumed_jtis (
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('pop', 'approval')),
    jti TEXT NOT NULL,
    session_id TEXT NOT NULL,
    expires_at_utc BIGINT NOT NULL,
    PRIMARY KEY (agent_id, kind, jti)
);

CREATE INDEX IF NOT EXISTS idx_consumed_jtis_agent_session_expires
    ON __SCHEMA__.consumed_jtis (agent_id, session_id, expires_at_utc);

CREATE INDEX IF NOT EXISTS idx_consumed_jtis_agent_expires
    ON __SCHEMA__.consumed_jtis (agent_id, expires_at_utc);

CREATE TABLE IF NOT EXISTS __SCHEMA__.epoch_watermarks (
    agent_id TEXT PRIMARY KEY,
    max_bundle_epoch BIGINT NOT NULL DEFAULT 0 CHECK (max_bundle_epoch >= 0),
    max_revocation_epoch BIGINT NOT NULL DEFAULT 0 CHECK (max_revocation_epoch >= 0),
    updated_at_utc BIGINT NOT NULL DEFAULT 0 CHECK (updated_at_utc >= 0)
);

CREATE TABLE IF NOT EXISTS __SCHEMA__.pruned_watermarks (
    agent_id TEXT PRIMARY KEY,
    max_pruned_created_utc BIGINT NOT NULL DEFAULT 0 CHECK (max_pruned_created_utc >= 0),
    updated_at_utc BIGINT NOT NULL DEFAULT 0 CHECK (updated_at_utc >= 0)
);

CREATE TABLE IF NOT EXISTS __SCHEMA__.inflight_intents (
    agent_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    worker_instance_id TEXT NOT NULL,
    lease_expires_at_utc BIGINT NOT NULL,
    tool_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    worst_taints_json TEXT NOT NULL,
    worst_zones_json TEXT NOT NULL,
    created_at_utc BIGINT NOT NULL,
    PRIMARY KEY (agent_id, entry_id)
);

CREATE INDEX IF NOT EXISTS idx_inflight_intents_agent_session
    ON __SCHEMA__.inflight_intents (agent_id, session_id);

CREATE TABLE IF NOT EXISTS __SCHEMA__.session_tombstones (
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    sealed_at_utc BIGINT NOT NULL,
    expires_at_utc BIGINT NOT NULL,
    PRIMARY KEY (agent_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_session_tombstones_agent_expires
    ON __SCHEMA__.session_tombstones (agent_id, expires_at_utc);

-- Defense-in-depth append-only trigger function (runs in addition to 3-role
-- REVOKE grants below so single-role or owner connections also fail closed).
-- SECURITY INVOKER with zero catalog lookups in the body requires no
-- function-level search-path override.
-- Note: owners/superusers can still bypass triggers via DETACH PARTITION,
-- DROP TABLE, ALTER TABLE ... DISABLE TRIGGER, DROP TRIGGER, CREATE OR REPLACE
-- FUNCTION, or session_replication_role = 'replica'; external immutable log
-- shipping remains mandatory for privileged-rollback defense.
CREATE OR REPLACE FUNCTION __SCHEMA__.ledger_entries_append_only_fn()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
BEGIN
    RAISE EXCEPTION 'ledger_entries is append-only';
END;
$$;

__LEDGER_DDL__

CREATE INDEX IF NOT EXISTS idx_ledger_entries_agent_session_seq
    ON __SCHEMA__.ledger_entries (agent_id, session_id, seq);

CREATE INDEX IF NOT EXISTS idx_ledger_entries_session_entry
    ON __SCHEMA__.ledger_entries (session_id, entry_id);

-- Row-level BEFORE UPDATE OR DELETE triggers clone to child partitions in PG 14+.
-- Statement-level BEFORE TRUNCATE triggers do NOT clone to child partitions, so
-- attach a BEFORE TRUNCATE trigger to each child partition (see --partitioned).
CREATE OR REPLACE TRIGGER ledger_entries_no_update_or_delete
    BEFORE UPDATE OR DELETE ON __SCHEMA__.ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION __SCHEMA__.ledger_entries_append_only_fn();

CREATE OR REPLACE TRIGGER ledger_entries_no_truncate
    BEFORE TRUNCATE ON __SCHEMA__.ledger_entries
    FOR EACH STATEMENT
    EXECUTE FUNCTION __SCHEMA__.ledger_entries_append_only_fn();

-- ---------------------------------------------------------------------------
-- 3-Role Least-Privilege Grants (uncomment and substitute your role names)
-- ---------------------------------------------------------------------------
-- Migration role owns schema __SCHEMA__ and executes DDL above.
--
-- Runtime role (read/write hot state; append-only on ledger_entries):
-- GRANT USAGE ON SCHEMA __SCHEMA__ TO kest_runtime_role;
-- GRANT SELECT ON __SCHEMA__.kest_schema_version TO kest_runtime_role;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON
--     __SCHEMA__.session_state,
--     __SCHEMA__.unpersisted_handoff_heads,
--     __SCHEMA__.consumed_jtis,
--     __SCHEMA__.epoch_watermarks,
--     __SCHEMA__.pruned_watermarks,
--     __SCHEMA__.inflight_intents,
--     __SCHEMA__.session_tombstones
--   TO kest_runtime_role;
-- GRANT SELECT, INSERT ON __SCHEMA__.ledger_entries TO kest_runtime_role;
-- REVOKE UPDATE, DELETE, TRUNCATE ON __SCHEMA__.ledger_entries FROM kest_runtime_role;
-- (Do NOT grant direct UPDATE/DELETE/TRUNCATE on child partitions to kest_runtime_role.)
--
-- Verifier role (read-only audit / kest verify & kest explain):
-- GRANT USAGE ON SCHEMA __SCHEMA__ TO kest_verifier_role;
-- GRANT SELECT ON ALL TABLES IN SCHEMA __SCHEMA__ TO kest_verifier_role;
-- ALTER DEFAULT PRIVILEGES IN SCHEMA __SCHEMA__ GRANT SELECT ON TABLES TO kest_verifier_role;
--
-- Optional DB-enforced multi-agent RLS template (8 agent_id-keyed tables;
-- excludes kest_schema_version). Bind policies to server-authenticated
-- current_user — never to client-settable custom GUCs.
--
-- ALTER TABLE __SCHEMA__.session_state ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_session_state ON __SCHEMA__.session_state
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.unpersisted_handoff_heads ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_unpersisted_handoff_heads ON __SCHEMA__.unpersisted_handoff_heads
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.consumed_jtis ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_consumed_jtis ON __SCHEMA__.consumed_jtis
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.epoch_watermarks ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_epoch_watermarks ON __SCHEMA__.epoch_watermarks
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.pruned_watermarks ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_pruned_watermarks ON __SCHEMA__.pruned_watermarks
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.inflight_intents ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_inflight_intents ON __SCHEMA__.inflight_intents
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.session_tombstones ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_session_tombstones ON __SCHEMA__.session_tombstones
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
-- ALTER TABLE __SCHEMA__.ledger_entries ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY kest_agent_isolation_ledger_entries ON __SCHEMA__.ledger_entries
--     USING (agent_id = current_user) WITH CHECK (agent_id = current_user);
--
-- Managed PostgreSQL (RDS/Aurora, Lakebase, Supabase, Neon) non-superusers
-- typically cannot hold BYPASSRLS. When enabling RLS above, also grant the
-- read-only verifier role permissive SELECT access on all 8 tables so
-- `kest verify` / `kest explain` do not vacuously read 0 rows:
--
-- CREATE POLICY kest_verifier_select_session_state ON __SCHEMA__.session_state
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_unpersisted_handoff_heads ON __SCHEMA__.unpersisted_handoff_heads
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_consumed_jtis ON __SCHEMA__.consumed_jtis
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_epoch_watermarks ON __SCHEMA__.epoch_watermarks
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_pruned_watermarks ON __SCHEMA__.pruned_watermarks
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_inflight_intents ON __SCHEMA__.inflight_intents
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_session_tombstones ON __SCHEMA__.session_tombstones
--     FOR SELECT TO kest_verifier_role USING (true);
-- CREATE POLICY kest_verifier_select_ledger_entries ON __SCHEMA__.ledger_entries
--     FOR SELECT TO kest_verifier_role USING (true);
"""


def render_postgres_schema_sql(schema: str = "kest", *, partitioned: bool = False) -> str:
    """Render idempotent PostgreSQL 14+ DDL for ``PostgresCoalescedStore``.

    3-role least-privilege grants and ``agent_id = current_user`` RLS guidance
    are emitted as SQL comments so piping output directly into ``psql`` executes
    without unbound role placeholders.
    """
    s = validate_pg_schema_name(schema)
    ledger_tpl = _LEDGER_PARTITIONED_TEMPLATE if partitioned else _LEDGER_PLAIN_TEMPLATE
    return (
        _SCHEMA_SQL_TEMPLATE.replace("__LEDGER_DDL__", ledger_tpl)
        .replace("__SCHEMA__", s)
        .replace("__SCHEMA_VERSION__", str(POSTGRES_SCHEMA_VERSION))
    )


__all__ = [
    "POSTGRES_SCHEMA_VERSION",
    "render_postgres_schema_sql",
    "validate_pg_schema_name",
]
