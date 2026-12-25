from __future__ import annotations

import asyncio
import json
import logging
import math
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from kest_kernel import DenialCode, KernelEffect
from psycopg import sql

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.errors import KestDeniedError
from kest_runtime.stores._engine import (
    NeedRetryEvalError,
    StoredSessionState,
    _apply_state_mutations,
    _collect_lineage_taints,
    _extract_unverified_jws_payload,
    _normalize_trace_id,
    _sign_entry_jws,
    apply_deny_state_mutations_pure,
    check_unseen_session_admission_pure,
    compute_tombstone_expiry_pure,
    exceeds_result_return_quota_pure,
    has_coi_conflict_pure,
    hydrate_new_stored_session_pure,
    is_bundle_rollback_pure,
    parse_generated_session_created_utc,
    plan_expired_lease_recovery_pure,
    should_retry_taint_growth_pure,
    validate_identity_str,
    validate_no_nul,
    validate_nonneg_int,
    validate_positive_int,
)
from kest_runtime.stores._postgres_schema import (
    POSTGRES_SCHEMA_VERSION,
    validate_pg_schema_name,
)
from kest_runtime.stores._scrub import scrub_store_error
from kest_runtime.stores.base import (
    CommitResult,
    EntrySigner,
    InflightIntentRecord,
    LedgerRecord,
    PruneResult,
    SessionSnapshotData,
)

if TYPE_CHECKING:
    from psycopg_pool import AsyncConnectionPool

    from kest_runtime.otel import KestTelemetry

_T = TypeVar("_T")
_logger = logging.getLogger(__name__)
_CONTENTION_SQLSTATES: frozenset[str] = frozenset({"40001", "40P01"})
_RETRYABLE_SQLSTATES: frozenset[str] = _CONTENTION_SQLSTATES
_RESERVED_POOL_KWARGS: frozenset[str] = frozenset(
    {"conninfo", "open", "timeout", "min_size", "max_size", "max_lifetime"}
)
_MIN_PG_SERVER_VERSION_NUM = 140000
_GENERATED_ID_PARTITION_PADDING_SECONDS = 300


def _require_clock_row(row: Sequence[Any] | None) -> int:
    if row is None or row[0] is None:
        raise RuntimeError("PostgreSQL clock_timestamp() returned no row")
    return int(row[0])


def _validate_positive_int(name: str, value: Any) -> int:
    return validate_positive_int(name, value)


def _validate_nonneg_int(name: str, value: Any) -> int:
    return validate_nonneg_int(name, value)


def _validate_no_nul(name: str, value: str) -> str:
    return validate_no_nul(name, value)


def _validate_identity_str(name: str, value: str) -> str:
    return validate_identity_str(name, value)


def _validate_cooldown(value: float | None) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 10.0
    ):
        raise ValueError(
            f"opportunistic_prune_cooldown_seconds must be None or a finite number >= 10.0, got {value!r}"
        )
    return float(value)


def _validate_delay_params(
    base_delay_seconds: float, max_delay_seconds: float
) -> tuple[float, float]:
    for name, val in (
        ("base_delay_seconds", base_delay_seconds),
        ("max_delay_seconds", max_delay_seconds),
    ):
        if (
            isinstance(val, bool)
            or not isinstance(val, (int, float))
            or not math.isfinite(val)
            or val <= 0
        ):
            raise ValueError(f"{name} must be a positive finite number, got {val!r}")
    b = float(base_delay_seconds)
    m = float(max_delay_seconds)
    if b > m:
        raise ValueError("base_delay_seconds must be <= max_delay_seconds")
    return b, m


def _row_to_stored_session(row: Sequence[Any]) -> StoredSessionState:
    return StoredSessionState(
        session_id=str(row[0]),
        schema_version=str(row[1]),
        state_version=int(row[2]),
        next_seq=int(row[3]),
        tip_hash=str(row[4]),
        pinned_manifest_digest=str(row[5]),
        pinned_policy_digest=str(row[6]),
        pinned_bundle_epoch=int(row[7]),
        scope_taints=json.loads(str(row[8])),
        scope_parents=json.loads(str(row[9])),
        scope_limits=json.loads(str(row[10])),
        coi_locks=json.loads(str(row[11])),
        observed_zones=json.loads(str(row[12])),
        is_locked=bool(row[13]),
        quarantined_returns=int(row[14]),
        quarantined_return_bytes=int(row[15]),
        expires_at_utc=int(row[16]),
        root_hash=str(row[17]) if row[17] is not None else "",
    )


def _row_to_inflight(row: Sequence[Any]) -> InflightIntentRecord:
    return InflightIntentRecord(
        entry_id=str(row[0]),
        session_id=str(row[1]),
        scope_id=str(row[2]),
        worker_instance_id=str(row[3]),
        lease_expires_at_utc=int(row[4]),
        tool_id=str(row[5]),
        payload_sha256=str(row[6]),
        worst_taints=json.loads(str(row[7])),
        worst_zones=json.loads(str(row[8])),
        created_at_utc=int(row[9]),
    )


def _row_to_ledger(row: Sequence[Any]) -> LedgerRecord:
    return LedgerRecord(
        entry_id=str(row[0]),
        session_id=str(row[1]),
        seq=int(row[2]),
        parent_hashes=json.loads(str(row[3])),
        event_kind=str(row[4]),
        denial_code=str(row[5]) if row[5] is not None else None,
        entry_sha256=str(row[6]),
        jws_compact=str(row[7]),
        created_at_utc=int(row[8]),
        trace_id=_normalize_trace_id(str(row[9]) if row[9] is not None else None),
    )


def _extract_sqlstate(exc: BaseException) -> str | None:
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate:
        return sqlstate
    return None


@dataclass
class _PgQueries:
    """Pre-composed schema-qualified SQL statements using ``psycopg.sql.Identifier``."""

    schema: str

    def __post_init__(self) -> None:
        s = sql.Identifier(self.schema)

        def tbl(name: str) -> sql.Composed:
            return sql.SQL("{}.{}").format(s, sql.Identifier(name))

        self.t_version = tbl("kest_schema_version")
        self.t_session = tbl("session_state")
        self.t_handoff = tbl("unpersisted_handoff_heads")
        self.t_jtis = tbl("consumed_jtis")
        self.t_epoch = tbl("epoch_watermarks")
        self.t_pruned = tbl("pruned_watermarks")
        self.t_inflight = tbl("inflight_intents")
        self.t_tombstone = tbl("session_tombstones")
        self.t_ledger = tbl("ledger_entries")

        self.set_timeouts = sql.SQL(
            "SELECT set_config('lock_timeout', %s, true), set_config('statement_timeout', %s, true)"
        )
        self.set_statement_timeout = sql.SQL("SELECT set_config('statement_timeout', %s, true)")
        self.read_server_info = sql.SQL(
            "SELECT current_setting('server_version_num')::INTEGER, schema_version "
            "FROM {} WHERE singleton_id = 1"
        ).format(self.t_version)
        self.read_readiness = sql.SQL(
            "SELECT schema_version FROM {} WHERE singleton_id = 1"
        ).format(self.t_version)
        self.read_clock = sql.SQL("SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT")
        # Length-prefixed text encoding avoids PostgreSQL's prohibition on chr(0) in TEXT
        # while remaining strictly injective across arbitrary (agent_id, session_id) pairs.
        self.advisory_lock = sql.SQL(
            "SELECT pg_advisory_xact_lock("
            "hashtextextended(length(%s)::TEXT || ':' || %s || ':' || %s, 0))"
        )

        session_cols = sql.SQL(
            "session_id, schema_version, state_version, next_seq, tip_hash, "
            "pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch, "
            "scope_taints_json, scope_parents_json, scope_limits_json, "
            "coi_locks_json, observed_zones_json, is_locked, quarantined_returns, "
            "quarantined_return_bytes, expires_at_utc, root_hash"
        )
        self.select_session = sql.SQL(
            "SELECT {} FROM {} WHERE agent_id = %s AND session_id = %s"
        ).format(session_cols, self.t_session)
        self.select_session_for_update = sql.SQL(
            "SELECT {} FROM {} WHERE agent_id = %s AND session_id = %s FOR UPDATE"
        ).format(session_cols, self.t_session)

        self.upsert_session = sql.SQL(
            "INSERT INTO {} ("
            "agent_id, session_id, schema_version, state_version, next_seq, tip_hash, "
            "pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch, "
            "scope_taints_json, scope_parents_json, scope_limits_json, "
            "coi_locks_json, observed_zones_json, is_locked, quarantined_returns, "
            "quarantined_return_bytes, expires_at_utc, root_hash"
            ") VALUES ("
            "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s"
            ") ON CONFLICT (agent_id, session_id) DO UPDATE SET "
            "schema_version = EXCLUDED.schema_version, "
            "state_version = EXCLUDED.state_version, "
            "next_seq = EXCLUDED.next_seq, "
            "tip_hash = EXCLUDED.tip_hash, "
            "pinned_manifest_digest = EXCLUDED.pinned_manifest_digest, "
            "pinned_policy_digest = EXCLUDED.pinned_policy_digest, "
            "pinned_bundle_epoch = EXCLUDED.pinned_bundle_epoch, "
            "scope_taints_json = EXCLUDED.scope_taints_json, "
            "scope_parents_json = EXCLUDED.scope_parents_json, "
            "scope_limits_json = EXCLUDED.scope_limits_json, "
            "coi_locks_json = EXCLUDED.coi_locks_json, "
            "observed_zones_json = EXCLUDED.observed_zones_json, "
            "is_locked = EXCLUDED.is_locked, "
            "quarantined_returns = EXCLUDED.quarantined_returns, "
            "quarantined_return_bytes = EXCLUDED.quarantined_return_bytes, "
            "expires_at_utc = EXCLUDED.expires_at_utc, "
            "root_hash = EXCLUDED.root_hash"
        ).format(self.t_session)

        self.select_inflight = sql.SQL(
            "SELECT entry_id, session_id, scope_id, worker_instance_id, lease_expires_at_utc, "
            "tool_id, payload_sha256, worst_taints_json, worst_zones_json, created_at_utc "
            "FROM {} WHERE agent_id = %s AND session_id = %s "
            "ORDER BY created_at_utc ASC, entry_id ASC"
        ).format(self.t_inflight)
        self.insert_inflight = sql.SQL(
            "INSERT INTO {} ("
            "agent_id, entry_id, session_id, scope_id, worker_instance_id, "
            "lease_expires_at_utc, tool_id, payload_sha256, worst_taints_json, "
            "worst_zones_json, created_at_utc"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(self.t_inflight)
        self.delete_inflight_returning = sql.SQL(
            "DELETE FROM {} WHERE agent_id = %s AND entry_id = %s RETURNING entry_id"
        ).format(self.t_inflight)
        self.delete_inflight = sql.SQL(
            "DELETE FROM {} WHERE agent_id = %s AND entry_id = %s"
        ).format(self.t_inflight)

        self.select_epoch = sql.SQL(
            "SELECT max_bundle_epoch, max_revocation_epoch FROM {} WHERE agent_id = %s"
        ).format(self.t_epoch)
        self.upsert_epoch = sql.SQL(
            "INSERT INTO {} (agent_id, max_bundle_epoch, max_revocation_epoch, updated_at_utc) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (agent_id) DO UPDATE SET "
            "max_bundle_epoch = GREATEST({}.max_bundle_epoch, EXCLUDED.max_bundle_epoch), "
            "max_revocation_epoch = GREATEST({}.max_revocation_epoch, EXCLUDED.max_revocation_epoch), "
            "updated_at_utc = GREATEST({}.updated_at_utc, EXCLUDED.updated_at_utc)"
        ).format(self.t_epoch, self.t_epoch, self.t_epoch, self.t_epoch)

        self.select_pruned_watermark = sql.SQL(
            "SELECT max_pruned_created_utc FROM {} WHERE agent_id = %s"
        ).format(self.t_pruned)
        self.upsert_pruned_watermark = sql.SQL(
            "INSERT INTO {} (agent_id, max_pruned_created_utc, updated_at_utc) "
            "VALUES (%s, %s, %s) "
            "ON CONFLICT (agent_id) DO UPDATE SET "
            "max_pruned_created_utc = GREATEST({}.max_pruned_created_utc, EXCLUDED.max_pruned_created_utc), "
            "updated_at_utc = GREATEST({}.updated_at_utc, EXCLUDED.updated_at_utc)"
        ).format(self.t_pruned, self.t_pruned, self.t_pruned)

        self.select_tombstone = sql.SQL(
            "SELECT 1 FROM {} WHERE agent_id = %s AND session_id = %s AND expires_at_utc >= %s"
        ).format(self.t_tombstone)
        self.select_tombstone_expiry = sql.SQL(
            "SELECT expires_at_utc FROM {} WHERE agent_id = %s AND session_id = %s"
        ).format(self.t_tombstone)
        self.upsert_tombstone = sql.SQL(
            "INSERT INTO {} (agent_id, session_id, sealed_at_utc, expires_at_utc) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (agent_id, session_id) DO UPDATE SET "
            "sealed_at_utc = CASE WHEN EXCLUDED.expires_at_utc >= {}.expires_at_utc "
            "THEN EXCLUDED.sealed_at_utc ELSE {}.sealed_at_utc END, "
            "expires_at_utc = GREATEST({}.expires_at_utc, EXCLUDED.expires_at_utc)"
        ).format(self.t_tombstone, self.t_tombstone, self.t_tombstone, self.t_tombstone)

        self.select_handoff = sql.SQL(
            "SELECT root_hash, next_seq, tip_hash FROM {} WHERE agent_id = %s AND session_id = %s"
        ).format(self.t_handoff)
        self.upsert_handoff = sql.SQL(
            "INSERT INTO {} (agent_id, session_id, root_hash, next_seq, tip_hash, expires_at_utc) "
            "VALUES (%s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (agent_id, session_id) DO UPDATE SET "
            "root_hash = EXCLUDED.root_hash, "
            "next_seq = EXCLUDED.next_seq, "
            "tip_hash = EXCLUDED.tip_hash, "
            "expires_at_utc = EXCLUDED.expires_at_utc"
        ).format(self.t_handoff)
        self.delete_handoff = sql.SQL(
            "DELETE FROM {} WHERE agent_id = %s AND session_id = %s"
        ).format(self.t_handoff)

        self.select_active_jtis = sql.SQL(
            "SELECT kind, jti FROM {} WHERE agent_id = %s AND session_id = %s AND expires_at_utc >= %s"
        ).format(self.t_jtis)
        self.claim_jti = sql.SQL(
            "INSERT INTO {} (agent_id, kind, jti, session_id, expires_at_utc) "
            "VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (agent_id, kind, jti) DO UPDATE SET "
            "session_id = EXCLUDED.session_id, "
            "expires_at_utc = EXCLUDED.expires_at_utc "
            "WHERE {}.expires_at_utc < %s "
            "RETURNING jti"
        ).format(self.t_jtis, self.t_jtis)
        self.delete_jti = sql.SQL(
            "DELETE FROM {} WHERE agent_id = %s AND kind = %s AND jti = %s "
            "AND session_id = %s AND expires_at_utc = %s"
        ).format(self.t_jtis)

        self.insert_ledger = sql.SQL(
            "INSERT INTO {} ("
            "created_at_utc, entry_id, agent_id, worker_instance_id, session_id, seq, "
            "parent_hashes_json, event_kind, denial_code, entry_sha256, jws_compact, trace_id"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(self.t_ledger)
        self.select_ledger_head_any = sql.SQL(
            "SELECT seq, entry_sha256 FROM {} "
            "WHERE agent_id = %s AND session_id = %s "
            "ORDER BY seq DESC LIMIT 1"
        ).format(self.t_ledger)
        self.select_ledger_head_bounded = sql.SQL(
            "SELECT seq, entry_sha256 FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND created_at_utc >= %s "
            "ORDER BY seq DESC LIMIT 1"
        ).format(self.t_ledger)
        self.select_ledger_root_any = sql.SQL(
            "SELECT entry_sha256 FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND seq = 0 "
            "ORDER BY created_at_utc ASC, entry_id ASC LIMIT 1"
        ).format(self.t_ledger)
        self.select_ledger_root_bounded = sql.SQL(
            "SELECT entry_sha256 FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND created_at_utc >= %s AND seq = 0 "
            "ORDER BY created_at_utc ASC, entry_id ASC LIMIT 1"
        ).format(self.t_ledger)
        self.exists_non_deny_any = sql.SQL(
            "SELECT EXISTS (SELECT 1 FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND event_kind != 'DENY')"
        ).format(self.t_ledger)
        self.exists_non_deny_bounded = sql.SQL(
            "SELECT EXISTS (SELECT 1 FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND created_at_utc >= %s "
            "AND event_kind != 'DENY')"
        ).format(self.t_ledger)
        self.select_deny_jws_any = sql.SQL(
            "SELECT jws_compact FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND event_kind = 'DENY'"
        ).format(self.t_ledger)
        self.select_deny_jws_bounded = sql.SQL(
            "SELECT jws_compact FROM {} "
            "WHERE agent_id = %s AND session_id = %s AND created_at_utc >= %s "
            "AND event_kind = 'DENY'"
        ).format(self.t_ledger)
        self.select_session_entries = sql.SQL(
            "SELECT entry_id, session_id, seq, parent_hashes_json, event_kind, "
            "denial_code, entry_sha256, jws_compact, created_at_utc, trace_id "
            "FROM {} WHERE agent_id = %s AND session_id = %s ORDER BY seq ASC"
        ).format(self.t_ledger)
        self.select_session_entries_limit = sql.SQL(
            "SELECT entry_id, session_id, seq, parent_hashes_json, event_kind, "
            "denial_code, entry_sha256, jws_compact, created_at_utc, trace_id "
            "FROM {} WHERE agent_id = %s AND session_id = %s ORDER BY seq ASC LIMIT %s"
        ).format(self.t_ledger)
        self.exists_entry = sql.SQL(
            "SELECT 1 FROM {} WHERE agent_id = %s AND session_id = %s AND entry_id = %s LIMIT 1"
        ).format(self.t_ledger)

        # Atomic SKIP LOCKED pruning CTEs
        self.prune_sessions = sql.SQL(
            "WITH doomed AS ("
            "  SELECT s.agent_id, s.session_id FROM {} s "
            "  WHERE s.agent_id = %s AND s.expires_at_utc < %s "
            "    AND NOT EXISTS ("
            "      SELECT 1 FROM {} i "
            "      WHERE i.agent_id = s.agent_id AND i.session_id = s.session_id"
            "    ) "
            "  LIMIT %s FOR UPDATE SKIP LOCKED"
            ") DELETE FROM {} s USING doomed "
            "WHERE s.agent_id = doomed.agent_id AND s.session_id = doomed.session_id "
            "RETURNING s.session_id"
        ).format(self.t_session, self.t_inflight, self.t_session)
        self.prune_tombstones = sql.SQL(
            "WITH doomed AS ("
            "  SELECT agent_id, session_id FROM {} "
            "  WHERE agent_id = %s AND expires_at_utc < %s "
            "  LIMIT %s FOR UPDATE SKIP LOCKED"
            ") DELETE FROM {} t USING doomed "
            "WHERE t.agent_id = doomed.agent_id AND t.session_id = doomed.session_id "
            "RETURNING t.session_id"
        ).format(self.t_tombstone, self.t_tombstone)
        self.prune_jtis = sql.SQL(
            "WITH doomed AS ("
            "  SELECT agent_id, kind, jti FROM {} "
            "  WHERE agent_id = %s AND expires_at_utc < %s "
            "  LIMIT %s FOR UPDATE SKIP LOCKED"
            ") DELETE FROM {} j USING doomed "
            "WHERE j.agent_id = doomed.agent_id AND j.kind = doomed.kind AND j.jti = doomed.jti "
            "RETURNING j.jti"
        ).format(self.t_jtis, self.t_jtis)
        self.prune_handoffs = sql.SQL(
            "WITH doomed AS ("
            "  SELECT agent_id, session_id FROM {} "
            "  WHERE agent_id = %s AND expires_at_utc < %s "
            "  LIMIT %s FOR UPDATE SKIP LOCKED"
            ") DELETE FROM {} h USING doomed "
            "WHERE h.agent_id = doomed.agent_id AND h.session_id = doomed.session_id "
            "RETURNING h.session_id"
        ).format(self.t_handoff, self.t_handoff)


class PostgresCoalescedStore:
    """Async PostgreSQL 14+ store implementing ``SessionStateStore`` and ``LineageStore``."""

    backend_name = "postgres"

    def __init__(
        self,
        pool: AsyncConnectionPool[Any],
        *,
        schema: str = "kest",
        agent_id: str | None = None,
        worker_instance_id: str | None = None,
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
    ) -> None:
        self._schema = validate_pg_schema_name(schema)
        self._pool = pool
        self._agent_id = (
            _validate_identity_str("agent_id", agent_id) if agent_id is not None else None
        )
        self._explicit_worker_instance_id = worker_instance_id is not None
        self._worker_instance_id = (
            _validate_identity_str("worker_instance_id", worker_instance_id)
            if worker_instance_id is not None
            else "kest-worker"
        )
        self.session_ttl_seconds = _validate_positive_int(
            "session_ttl_seconds", session_ttl_seconds
        )
        self.lease_ttl_seconds = _validate_positive_int("lease_ttl_seconds", lease_ttl_seconds)
        self.custom_tombstone_ttl_seconds = _validate_positive_int(
            "custom_tombstone_ttl_seconds", custom_tombstone_ttl_seconds
        )
        self.lock_timeout_ms = _validate_positive_int("lock_timeout_ms", lock_timeout_ms)
        self.statement_timeout_ms = _validate_positive_int(
            "statement_timeout_ms", statement_timeout_ms
        )
        self.max_retries = _validate_nonneg_int("max_retries", max_retries)
        self.base_delay_seconds, self.max_delay_seconds = _validate_delay_params(
            base_delay_seconds, max_delay_seconds
        )
        self.opportunistic_prune_cooldown_seconds = _validate_cooldown(
            opportunistic_prune_cooldown_seconds
        )
        self._explicit_clock_override = clock_override is not None
        self._clock_override = clock_override
        self._telemetry = telemetry
        self._owns_pool = bool(owns_pool)
        self._initialized = False
        self._closing = False
        self._closed = False
        self._last_prune_at_utc: int | None = None
        self._last_prune_monotonic: float | None = None
        self._prune_inflight = False
        self._last_error: str | None = None
        self._q = _PgQueries(self._schema)

    @classmethod
    def from_conninfo(
        cls,
        conninfo: str,
        *,
        schema: str = "kest",
        min_size: int = 0,
        max_size: int = 10,
        max_lifetime: float = 600.0,
        pool_timeout: float = 5.0,
        pool_kwargs: dict[str, Any] | None = None,
        agent_id: str | None = None,
        worker_instance_id: str | None = None,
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
    ) -> PostgresCoalescedStore:
        from psycopg_pool import AsyncConnectionPool

        validate_pg_schema_name(schema)
        merged = dict(pool_kwargs or {})
        conflicts = sorted(_RESERVED_POOL_KWARGS.intersection(merged.keys()))
        if conflicts:
            raise ValueError(
                f"pool_kwargs must not override reserved pool parameters: {', '.join(conflicts)}"
            )
        raw_inner = merged.pop("kwargs", None)
        if raw_inner is not None and not isinstance(raw_inner, Mapping):
            raise ValueError(
                f"pool_kwargs['kwargs'] must be a mapping or None, got {type(raw_inner).__name__}"
            )
        inner_kw: dict[str, Any] = {"prepare_threshold": None}
        if raw_inner is not None:
            inner_kw.update(raw_inner)
        inner_kw["prepare_threshold"] = None

        pool = AsyncConnectionPool(
            conninfo=conninfo,
            min_size=min_size,
            max_size=max_size,
            max_lifetime=max_lifetime,
            timeout=pool_timeout,
            open=False,
            kwargs=inner_kw,
            **merged,
        )
        return cls(
            pool=pool,
            schema=schema,
            agent_id=agent_id,
            worker_instance_id=worker_instance_id,
            session_ttl_seconds=session_ttl_seconds,
            lease_ttl_seconds=lease_ttl_seconds,
            custom_tombstone_ttl_seconds=custom_tombstone_ttl_seconds,
            lock_timeout_ms=lock_timeout_ms,
            statement_timeout_ms=statement_timeout_ms,
            max_retries=max_retries,
            base_delay_seconds=base_delay_seconds,
            max_delay_seconds=max_delay_seconds,
            opportunistic_prune_cooldown_seconds=opportunistic_prune_cooldown_seconds,
            clock_override=clock_override,
            telemetry=telemetry,
            owns_pool=True,
        )

    def configure_identity(
        self,
        agent_id: str,
        worker_instance_id: str | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        validated_agent = _validate_identity_str("agent_id", agent_id)
        if self._agent_id is not None and self._agent_id != validated_agent:
            raise ValueError(
                f"PostgresCoalescedStore already bound to agent_id {self._agent_id!r}; "
                f"cannot rebind to {validated_agent!r}"
            )
        self._agent_id = validated_agent
        if worker_instance_id is not None:
            validated_worker = _validate_identity_str("worker_instance_id", worker_instance_id)
            if not self._explicit_worker_instance_id:
                self._worker_instance_id = validated_worker
        if clock is not None and not self._explicit_clock_override:
            self._clock_override = clock

    async def initialize(self) -> None:
        if self._closing or self._closed:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                "PostgreSQL store is closed",
            )
        if self._initialized:
            return
        try:
            with internal_io_scope():
                if self._owns_pool:
                    await self._pool.open(wait=True)
                async with (
                    self._acquire_connection() as conn,
                    conn.transaction(),
                    conn.pipeline(),
                ):
                    c_to = await conn.execute(
                        self._q.set_statement_timeout,
                        (f"{self.statement_timeout_ms}ms",),
                    )
                    cur = await conn.execute(self._q.read_server_info)
                    await c_to.fetchone()
                    row = await cur.fetchone()
            if row is None:
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"{self._schema}.kest_schema_version has no version row",
                )
            server_version_num = int(row[0])
            schema_version = int(row[1])
            if server_version_num < _MIN_PG_SERVER_VERSION_NUM:
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"PostgreSQL 14+ required (server_version_num={server_version_num})",
                )
            if schema_version != POSTGRES_SCHEMA_VERSION:
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"Unsupported {self._schema}.kest_schema_version={schema_version} "
                    f"(expected {POSTGRES_SCHEMA_VERSION})",
                )
            self._last_error = None
            self._initialized = True
        except KestDeniedError as exc:
            self._initialized = False
            self._last_error = scrub_store_error(exc.detail or exc.code.value)
            await self._cleanup_owned_pool_on_init_failure()
            raise
        except Exception as exc:
            self._initialized = False
            scrubbed = scrub_store_error(str(exc))
            self._last_error = scrubbed
            await self._cleanup_owned_pool_on_init_failure()
            raise KestDeniedError(DenialCode.SESSION_STORE_UNAVAILABLE, "", "", scrubbed) from exc

    async def _cleanup_owned_pool_on_init_failure(self) -> None:
        if self._owns_pool:
            self._closing = True
            try:
                with internal_io_scope():
                    await self._pool.close()
                self._closed = True
            except Exception as exc:  # noqa: BLE001 - best-effort pool close after init failure
                _logger.debug(
                    "Ignored pool close error after initialize failure: %s",
                    scrub_store_error(str(exc)),
                )

    async def close(self, timeout_seconds: float = 10.0) -> None:
        if self._closed:
            return
        self._closing = True
        if self._owns_pool:
            with internal_io_scope():
                await asyncio.wait_for(self._pool.close(), timeout=max(0.0, timeout_seconds))
        self._closed = True

    def health_status(self) -> dict[str, Any]:
        get_stats = getattr(self._pool, "get_stats", None)
        pool_stats: dict[str, Any] = dict(get_stats()) if callable(get_stats) else {}
        return {
            "backend": self.backend_name,
            "initialized": self._initialized,
            "closed": self._closed,
            "owns_pool": self._owns_pool,
            "schema": self._schema,
            "agent_id": self._agent_id,
            "last_prune_at_utc": self._last_prune_at_utc,
            "last_error": self._last_error,
            "pool_stats": pool_stats,
        }

    async def check_readiness(self) -> bool:
        if not self._initialized or self._closing or self._closed:
            return False
        try:
            with internal_io_scope():
                async with (
                    self._acquire_connection() as conn,
                    conn.transaction(),
                    conn.pipeline(),
                ):
                    c_to = await conn.execute(
                        self._q.set_statement_timeout,
                        (f"{self.statement_timeout_ms}ms",),
                    )
                    cur = await conn.execute(self._q.read_readiness)
                    await c_to.fetchone()
                    row = await cur.fetchone()
            ok = row is not None and int(row[0]) == POSTGRES_SCHEMA_VERSION
            if ok:
                self._last_error = None
            else:
                self._last_error = "schema_version mismatch or missing row"
            return ok
        except KestDeniedError:
            raise
        except Exception as exc:  # noqa: BLE001 - readiness probe scrubs IAM/SDK/DB errors
            self._last_error = scrub_store_error(str(exc))
            return False

    def _require_ready(self, *, entry_id: str = "", trace_id: str = "") -> str:
        if self._closing or self._closed or not self._initialized or self._agent_id is None:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                entry_id,
                trace_id,
                "PostgresCoalescedStore requires initialize() and bound agent_id",
            )
        return self._agent_id

    def _resolve_now(self, server_now_utc: int) -> int:
        if self._clock_override is not None:
            return int(self._clock_override())
        return int(server_now_utc)

    @asynccontextmanager
    async def _acquire_connection(self) -> AsyncIterator[Any]:
        t0 = time.perf_counter()
        async with self._pool.connection() as conn:
            if getattr(conn, "prepare_threshold", None) is not None:
                conn.prepare_threshold = None
            if self._telemetry is not None:
                wait_ms = (time.perf_counter() - t0) * 1000.0
                self._telemetry.record_postgres_pool_wait(wait_ms)
            yield conn

    async def _run_with_retries(
        self,
        op: Callable[[Any], Awaitable[_T]],
        *,
        error_code: DenialCode,
        entry_id: str = "",
        trace_id: str = "",
        retryable_sqlstates: frozenset[str] = _RETRYABLE_SQLSTATES,
    ) -> _T:
        attempt = 0
        while True:
            try:
                with internal_io_scope():
                    async with self._acquire_connection() as conn:
                        return await op(conn)
            except (NeedRetryEvalError, KestDeniedError):
                raise
            except Exception as exc:
                sqlstate = _extract_sqlstate(exc)
                if sqlstate in retryable_sqlstates and attempt < self.max_retries:
                    attempt += 1
                    if self._telemetry is not None:
                        self._telemetry.record_postgres_tx_retry(sqlstate)
                    cap = min(
                        self.max_delay_seconds, self.base_delay_seconds * (2 ** (attempt - 1))
                    )
                    delay = (secrets.randbelow(10_000) / 10_000.0) * cap
                    await asyncio.sleep(delay)
                    continue
                scrubbed = scrub_store_error(str(exc))
                self._last_error = scrubbed
                raise KestDeniedError(error_code, entry_id, trace_id, scrubbed) from exc

    async def _ensure_root_hash_if_missing(
        self,
        conn: Any,
        agent_id: str,
        state: StoredSessionState,
    ) -> None:
        if state.next_seq == 0 or state.root_hash:
            return
        parsed = parse_generated_session_created_utc(state.session_id)
        if parsed is not None:
            cur = await conn.execute(
                self._q.select_ledger_root_bounded,
                (agent_id, state.session_id, parsed - _GENERATED_ID_PARTITION_PADDING_SECONDS),
            )
        else:
            cur = await conn.execute(
                self._q.select_ledger_root_any,
                (agent_id, state.session_id),
            )
        row = await cur.fetchone()
        if row is not None and row[0]:
            state.root_hash = str(row[0])

    async def _maybe_opportunistic_prune(self) -> None:
        cooldown = self.opportunistic_prune_cooldown_seconds
        if cooldown is None or self._prune_inflight:
            return
        now_mono = time.monotonic()
        if (
            self._last_prune_monotonic is not None
            and now_mono - self._last_prune_monotonic < cooldown
        ):
            return
        self._prune_inflight = True
        try:
            await self.prune_expired(batch_size=500)
        except KestDeniedError as exc:
            # Surface runtime-tripwire violations loudly rather than masking unscoped hook I/O.
            if exc.code == DenialCode.EXECUTION_PERMIT_MISSING:
                raise
            _logger.debug(
                "Opportunistic prune denied (ignored after commit): %s",
                scrub_store_error(exc.detail or str(exc)),
            )
            if self._telemetry is not None:
                self._telemetry.record_store_error(self.backend_name)
        except Exception as exc:  # noqa: BLE001 - post-commit opportunistic prune must not fail call
            _logger.debug(
                "Opportunistic prune failed (ignored after commit): %s",
                scrub_store_error(str(exc)),
            )
            if self._telemetry is not None:
                self._telemetry.record_store_error(self.backend_name)
        finally:
            self._prune_inflight = False

    async def _cold_miss_only_handoff_denies(
        self,
        conn: Any,
        agent_id: str,
        session_id: str,
    ) -> tuple[bool, str | None]:
        parsed = parse_generated_session_created_utc(session_id)
        if parsed is not None:
            lower = parsed - _GENERATED_ID_PARTITION_PADDING_SECONDS
            cur_exists = await conn.execute(
                self._q.exists_non_deny_bounded, (agent_id, session_id, lower)
            )
            exists_row = await cur_exists.fetchone()
            if exists_row is not None and bool(exists_row[0]):
                return False, None
            cur_jws = await conn.execute(
                self._q.select_deny_jws_bounded, (agent_id, session_id, lower)
            )
            jws_rows = await cur_jws.fetchall()
            cur_root = await conn.execute(
                self._q.select_ledger_root_bounded, (agent_id, session_id, lower)
            )
            root_row = await cur_root.fetchone()
        else:
            cur_exists = await conn.execute(self._q.exists_non_deny_any, (agent_id, session_id))
            exists_row = await cur_exists.fetchone()
            if exists_row is not None and bool(exists_row[0]):
                return False, None
            cur_jws = await conn.execute(self._q.select_deny_jws_any, (agent_id, session_id))
            jws_rows = await cur_jws.fetchall()
            cur_root = await conn.execute(self._q.select_ledger_root_any, (agent_id, session_id))
            root_row = await cur_root.fetchone()

        if not jws_rows:
            return False, None
        for r in jws_rows:
            claims = _extract_unverified_jws_payload(str(r[0]))
            if (
                not isinstance(claims, dict)
                or claims.get("event_kind") != "DENY"
                or claims.get("action_kind") not in ("HandoffIn", "McpCall")
            ):
                return False, None
        root_hash = str(root_row[0]) if root_row is not None and root_row[0] is not None else None
        return True, root_hash

    async def _fetch_unseen_bundle(
        self,
        conn: Any,
        agent_id: str,
        session_id: str,
    ) -> tuple[
        StoredSessionState | None,
        list[InflightIntentRecord],
        int,
        int,
        int,
        bool,
        tuple[str, int, str] | None,
        tuple[int, str | None],
        bool,
        str | None,
        int,
    ]:
        parsed = parse_generated_session_created_utc(session_id)
        async with conn.pipeline():
            c_lock = await conn.execute(self._q.advisory_lock, (agent_id, agent_id, session_id))
            c_sess = await conn.execute(self._q.select_session_for_update, (agent_id, session_id))
            c_clk = await conn.execute(self._q.read_clock)
            c_infl = await conn.execute(self._q.select_inflight, (agent_id, session_id))
            c_ep = await conn.execute(self._q.select_epoch, (agent_id,))
            c_pw = await conn.execute(self._q.select_pruned_watermark, (agent_id,))
            c_tomb = await conn.execute(self._q.select_tombstone_expiry, (agent_id, session_id))
            c_hoff = await conn.execute(self._q.select_handoff, (agent_id, session_id))
            if parsed is not None:
                c_head = await conn.execute(
                    self._q.select_ledger_head_bounded,
                    (agent_id, session_id, parsed - _GENERATED_ID_PARTITION_PADDING_SECONDS),
                )
            else:
                c_head = await conn.execute(self._q.select_ledger_head_any, (agent_id, session_id))
            await c_lock.fetchone()
            sess_row = await c_sess.fetchone()
            clk_row = await c_clk.fetchone()
            infl_rows = await c_infl.fetchall()
            ep_row = await c_ep.fetchone()
            pw_row = await c_pw.fetchone()
            tomb_row = await c_tomb.fetchone()
            hoff_row = await c_hoff.fetchone()
            head_row = await c_head.fetchone()

        eff_now = self._resolve_now(_require_clock_row(clk_row))
        state = _row_to_stored_session(sess_row) if sess_row is not None else None
        inflight = [_row_to_inflight(r) for r in infl_rows]
        max_be = int(ep_row[0]) if ep_row is not None else 0
        max_re = int(ep_row[1]) if ep_row is not None else 0
        max_pw = int(pw_row[0]) if pw_row is not None else 0
        is_tombstoned = tomb_row is not None and int(tomb_row[0]) >= eff_now
        unpersisted_head = (
            (str(hoff_row[0]), int(hoff_row[1]), str(hoff_row[2])) if hoff_row is not None else None
        )
        ledger_head: tuple[int, str | None] = (
            (int(head_row[0]) + 1, str(head_row[1])) if head_row is not None else (0, None)
        )
        only_handoff_denies = False
        root_hash: str | None = None
        if (
            state is None
            and not is_tombstoned
            and unpersisted_head is None
            and ledger_head[0] > 0
            and ledger_head[1] is not None
        ):
            only_handoff_denies, root_hash = await self._cold_miss_only_handoff_denies(
                conn, agent_id, session_id
            )
        return (
            state,
            inflight,
            max_be,
            max_re,
            max_pw,
            is_tombstoned,
            unpersisted_head,
            ledger_head,
            only_handoff_denies,
            root_hash,
            eff_now,
        )

    async def _write_pipeline_and_ledger(
        self,
        conn: Any,
        agent_id: str,
        worker_instance_id: str,
        *,
        state: StoredSessionState,
        records: list[LedgerRecord],
        inflight_insert: InflightIntentRecord | None = None,
        expired_inflight_ids: list[str] | None = None,
        persist_session: bool = True,
        handoff_head_upsert: tuple[str, int, str, int] | None = None,
        epoch_upsert: tuple[int, int, int] | None = None,
    ) -> None:
        async with conn.pipeline():
            for rec in records:
                await conn.execute(
                    self._q.insert_ledger,
                    (
                        rec.created_at_utc,
                        rec.entry_id,
                        agent_id,
                        worker_instance_id,
                        rec.session_id,
                        rec.seq,
                        json.dumps(rec.parent_hashes),
                        rec.event_kind,
                        rec.denial_code,
                        rec.entry_sha256,
                        rec.jws_compact,
                        rec.trace_id,
                    ),
                )
            for expired_id in expired_inflight_ids or ():
                await conn.execute(self._q.delete_inflight, (agent_id, expired_id))
            if inflight_insert is not None:
                await conn.execute(
                    self._q.insert_inflight,
                    (
                        agent_id,
                        inflight_insert.entry_id,
                        inflight_insert.session_id,
                        inflight_insert.scope_id,
                        inflight_insert.worker_instance_id,
                        inflight_insert.lease_expires_at_utc,
                        inflight_insert.tool_id,
                        inflight_insert.payload_sha256,
                        json.dumps(inflight_insert.worst_taints),
                        json.dumps(inflight_insert.worst_zones),
                        inflight_insert.created_at_utc,
                    ),
                )
            if persist_session:
                await conn.execute(
                    self._q.upsert_session,
                    (
                        agent_id,
                        state.session_id,
                        state.schema_version,
                        state.state_version,
                        state.next_seq,
                        state.tip_hash,
                        state.pinned_manifest_digest,
                        state.pinned_policy_digest,
                        state.pinned_bundle_epoch,
                        json.dumps(state.scope_taints),
                        json.dumps(state.scope_parents),
                        json.dumps(state.scope_limits),
                        json.dumps(state.coi_locks),
                        json.dumps(state.observed_zones),
                        state.is_locked,
                        state.quarantined_returns,
                        state.quarantined_return_bytes,
                        state.expires_at_utc,
                        state.root_hash or None,
                    ),
                )
                await conn.execute(self._q.delete_handoff, (agent_id, state.session_id))
            elif handoff_head_upsert is not None:
                uh_root, uh_next_seq, uh_tip, uh_exp = handoff_head_upsert
                await conn.execute(
                    self._q.upsert_handoff,
                    (agent_id, state.session_id, uh_root, uh_next_seq, uh_tip, uh_exp),
                )
            if epoch_upsert is not None:
                new_be, new_re, ts = epoch_upsert
                await conn.execute(self._q.upsert_epoch, (agent_id, new_be, new_re, ts))

    def _sign_to_record(
        self,
        state: StoredSessionState,
        entry_signer: EntrySigner,
        *,
        entry_id: str,
        scope_id: str,
        event_kind: str,
        action_kind: str,
        denial_code: str | None,
        tool_id: str | None,
        zone_id: str | None,
        bundle_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        matched_cedar_rule_ids: list[str],
        payload_sha256: str,
        approval_jti: str | None,
        approver_kid: str | None,
        witnessed_peer: dict[str, str] | None,
        now_utc: int,
        trace_id: str | None,
        extra_parent_hashes: list[str] | None = None,
    ) -> tuple[LedgerRecord, str]:
        jws, entry_sha256, seq, parent_hashes = _sign_entry_jws(
            state,
            entry_signer,
            entry_id=entry_id,
            scope_id=scope_id,
            event_kind=event_kind,
            action_kind=action_kind,
            denial_code=denial_code,
            tool_id=tool_id,
            zone_id=zone_id,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            matched_cedar_rule_ids=matched_cedar_rule_ids,
            payload_sha256=payload_sha256,
            approval_jti=approval_jti,
            approver_kid=approver_kid,
            witnessed_peer=witnessed_peer,
            now_utc=now_utc,
            extra_parent_hashes=extra_parent_hashes,
        )
        root_hash = entry_sha256 if seq == 0 else state.root_hash
        if not root_hash:
            raise KestDeniedError(
                DenialCode.LEDGER_WRITE_FAILED,
                entry_id,
                trace_id or "",
                "missing root_hash for existing session chain",
            )
        rec = LedgerRecord(
            entry_id=entry_id,
            session_id=state.session_id,
            seq=seq,
            parent_hashes=parent_hashes,
            event_kind=event_kind,
            denial_code=denial_code,
            entry_sha256=entry_sha256,
            jws_compact=jws,
            created_at_utc=now_utc,
            trace_id=_normalize_trace_id(trace_id),
        )
        state.root_hash = root_hash
        state.next_seq = seq + 1
        state.tip_hash = entry_sha256
        return rec, root_hash

    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
        *,
        session_ttl_seconds: int | None = None,
        allow_unseen_handoff: bool = False,
    ) -> SessionSnapshotData | None:
        agent_id = self._require_ready()
        _validate_no_nul("session_id", session_id)
        ttl_seconds = (
            self.session_ttl_seconds if session_ttl_seconds is None else session_ttl_seconds
        )

        async def _op(conn: Any) -> SessionSnapshotData | None:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(
                        self._q.set_statement_timeout, (f"{self.statement_timeout_ms}ms",)
                    )
                    c_clk = await conn.execute(self._q.read_clock)
                    c_ep = await conn.execute(self._q.select_epoch, (agent_id,))
                    c_sess = await conn.execute(self._q.select_session, (agent_id, session_id))
                    c_infl = await conn.execute(self._q.select_inflight, (agent_id, session_id))
                    c_pw = await conn.execute(self._q.select_pruned_watermark, (agent_id,))
                    await c_to.fetchone()
                    clk_row = await c_clk.fetchone()
                    ep_row = await c_ep.fetchone()
                    sess_row = await c_sess.fetchone()
                    infl_rows = await c_infl.fetchall()
                    pw_row = await c_pw.fetchone()

                eff_now = self._resolve_now(_require_clock_row(clk_row))
                max_be = int(ep_row[0]) if ep_row is not None else 0
                max_re = int(ep_row[1]) if ep_row is not None else 0
                max_pw = int(pw_row[0]) if pw_row is not None else 0

                if sess_row is None:
                    c_tomb = await conn.execute(
                        self._q.select_tombstone, (agent_id, session_id, eff_now)
                    )
                    is_tomb = (await c_tomb.fetchone()) is not None
                    check_unseen_session_admission_pure(
                        session_id,
                        eff_now,
                        is_tombstoned=is_tomb,
                        max_pruned_created_utc=max_pw,
                        session_ttl_seconds=ttl_seconds,
                        allow_unseen_handoff=allow_unseen_handoff,
                        entry_id="",
                        trace_id="",
                    )
                    return None

                state = _row_to_stored_session(sess_row)
                inflight_all = [_row_to_inflight(r) for r in infl_rows]
                if eff_now > state.expires_at_utc and not inflight_all:
                    raise KestDeniedError(
                        DenialCode.SESSION_LOCKED, "", "", "session expired and sealed"
                    )
                active = [r for r in inflight_all if eff_now <= r.lease_expires_at_utc]
                expired = [r for r in inflight_all if eff_now > r.lease_expires_at_utc]
                c_jti = await conn.execute(
                    self._q.select_active_jtis, (agent_id, session_id, eff_now)
                )
                jti_rows = await c_jti.fetchall()
                pop_jtis: set[str] = set()
                app_jtis: set[str] = set()
                for kind, jti in jti_rows:
                    if kind == "pop":
                        pop_jtis.add(str(jti))
                    elif kind == "approval":
                        app_jtis.add(str(jti))
                return SessionSnapshotData(
                    local_agent_id="",
                    session_id=state.session_id,
                    scope_id=scope_id,
                    tip_hash=state.tip_hash,
                    state_version=state.state_version,
                    pinned_manifest_digest=state.pinned_manifest_digest,
                    pinned_policy_digest=state.pinned_policy_digest,
                    pinned_bundle_epoch=state.pinned_bundle_epoch,
                    is_locked=state.is_locked,
                    scope_taints=state.scope_taints,
                    scope_parents=state.scope_parents,
                    scope_limits=state.scope_limits,
                    coi_locks=state.coi_locks,
                    observed_zones=state.observed_zones,
                    quarantined_returns=state.quarantined_returns,
                    quarantined_return_bytes=state.quarantined_return_bytes,
                    max_bundle_epoch=max_be,
                    max_revocation_epoch=max_re,
                    active_inflight=active,
                    expired_inflight=expired,
                    consumed_pop_jtis=pop_jtis,
                    consumed_approval_jtis=app_jtis,
                )

        return await self._run_with_retries(_op, error_code=DenialCode.SESSION_STORE_UNAVAILABLE)

    async def get_epoch_watermarks(self) -> tuple[int, int]:
        agent_id = self._require_ready()

        async def _op(conn: Any) -> tuple[int, int]:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(
                        self._q.set_statement_timeout, (f"{self.statement_timeout_ms}ms",)
                    )
                    cur = await conn.execute(self._q.select_epoch, (agent_id,))
                    await c_to.fetchone()
                    row = await cur.fetchone()
                if row is None:
                    return (0, 0)
                return (int(row[0]), int(row[1]))

        return await self._run_with_retries(_op, error_code=DenialCode.SESSION_STORE_UNAVAILABLE)

    async def commit_precall_reservation(
        self,
        snapshot: SessionSnapshotData,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        entry_id: str,
        scope_id: str,
        tool_id: str,
        payload_sha256: str,
        bundle_epoch: int,
        revocation_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        egress_or_mutation: bool,
        zone_to_coi: dict[str, str],
        approval_jti: str | None = None,
        approver_kid: str | None = None,
        trace_id: str = "",
        action_kind: str = "ToolCall",
        pop_jti: str | None = None,
        pop_exp: int | None = None,
        allow_unseen_handoff: bool = False,
        state_scope_id: str | None = None,
        lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
        receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None]
        | None = None,
    ) -> CommitResult:
        agent_id = self._require_ready(entry_id=entry_id, trace_id=trace_id)
        _validate_no_nul("session_id", snapshot.session_id)
        worker_id = self._worker_instance_id
        lock_to = f"{self.lock_timeout_ms}ms"
        stmt_to = f"{self.statement_timeout_ms}ms"
        eff_state_scope_id = state_scope_id if state_scope_id is not None else scope_id

        async def _op(conn: Any) -> CommitResult:
            async with conn.transaction():
                # Round-Trip 1: Lock & read pipeline (clock_timestamp() strictly post-lock)
                async with conn.pipeline():
                    c_to = await conn.execute(self._q.set_timeouts, (lock_to, stmt_to))
                    c_sess = await conn.execute(
                        self._q.select_session_for_update, (agent_id, snapshot.session_id)
                    )
                    c_clk = await conn.execute(self._q.read_clock)
                    c_infl = await conn.execute(
                        self._q.select_inflight, (agent_id, snapshot.session_id)
                    )
                    c_ep = await conn.execute(self._q.select_epoch, (agent_id,))
                    await c_to.fetchone()
                    sess_row = await c_sess.fetchone()
                    clk_row = await c_clk.fetchone()
                    infl_rows = await c_infl.fetchall()
                    ep_row = await c_ep.fetchone()

                eff_now = self._resolve_now(_require_clock_row(clk_row))
                state = _row_to_stored_session(sess_row) if sess_row is not None else None
                inflight_all = [_row_to_inflight(r) for r in infl_rows]
                max_be = int(ep_row[0]) if ep_row is not None else 0
                max_re = int(ep_row[1]) if ep_row is not None else 0
                is_new_session = False

                if state is None:
                    (
                        state,
                        inflight_all,
                        max_be,
                        max_re,
                        max_pw,
                        is_tomb,
                        unpersisted_head,
                        ledger_head,
                        only_hoff,
                        root_hash,
                        eff_now,
                    ) = await self._fetch_unseen_bundle(conn, agent_id, snapshot.session_id)
                    if state is None:
                        is_new_session = True
                        check_unseen_session_admission_pure(
                            snapshot.session_id,
                            eff_now,
                            is_tombstoned=is_tomb,
                            max_pruned_created_utc=max_pw,
                            session_ttl_seconds=self.session_ttl_seconds,
                            allow_unseen_handoff=allow_unseen_handoff,
                            entry_id=entry_id,
                            trace_id=trace_id,
                        )
                        state, _, _ = hydrate_new_stored_session_pure(
                            snapshot,
                            session_ttl_seconds=self.session_ttl_seconds,
                            now_utc=eff_now,
                            unpersisted_head=unpersisted_head,
                            ledger_head=ledger_head,
                            only_handoff_denies=only_hoff,
                            root_hash=root_hash,
                            entry_id=entry_id,
                            trace_id=trace_id,
                        )
                    else:
                        if eff_now > state.expires_at_utc and not inflight_all:
                            raise KestDeniedError(
                                DenialCode.SESSION_LOCKED,
                                entry_id,
                                trace_id,
                                "session expired and sealed",
                            )
                        state.expires_at_utc = eff_now + self.session_ttl_seconds
                else:
                    if eff_now > state.expires_at_utc and not inflight_all:
                        raise KestDeniedError(
                            DenialCode.SESSION_LOCKED,
                            entry_id,
                            trace_id,
                            "session expired and sealed",
                        )
                    state.expires_at_utc = eff_now + self.session_ttl_seconds

                persist_deny = not (is_new_session and action_kind in ("HandoffIn", "McpCall"))
                await self._ensure_root_hash_if_missing(conn, agent_id, state)
                active_inflight, expired_ids, indet_records = plan_expired_lease_recovery_pure(
                    state,
                    inflight_all,
                    entry_signer,
                    now_utc=eff_now,
                    zone_to_coi=zone_to_coi,
                )
                mutations = json.loads(effect.state_mutations_json)
                matched_rules = list(effect.matched_cedar_rule_ids)

                async def _commit_deny(code: DenialCode, rule_ids: list[str]) -> CommitResult:
                    deny_rec, root_h = self._sign_to_record(
                        state,
                        entry_signer,
                        entry_id=entry_id,
                        scope_id=scope_id,
                        event_kind="DENY",
                        action_kind=action_kind,
                        denial_code=code.value,
                        tool_id=tool_id,
                        zone_id=None,
                        bundle_epoch=bundle_epoch,
                        manifest_digest=manifest_digest,
                        enforcement_mode=enforcement_mode,
                        matched_cedar_rule_ids=rule_ids,
                        payload_sha256=payload_sha256,
                        approval_jti=None,
                        approver_kid=None,
                        witnessed_peer=None,
                        now_utc=eff_now,
                        trace_id=trace_id,
                    )
                    signed_rcpt: str | None = None
                    if receipt_finalizer is not None:
                        signed_rcpt = receipt_finalizer(
                            state.session_id,
                            entry_id,
                            deny_rec.entry_sha256,
                            "Deny",
                            code.value,
                            state.is_locked,
                        )
                    handoff_upsert = (
                        (root_h, state.next_seq, state.tip_hash, state.expires_at_utc)
                        if not persist_deny
                        else None
                    )
                    await self._write_pipeline_and_ledger(
                        conn,
                        agent_id,
                        worker_id,
                        state=state,
                        records=[*indet_records, deny_rec],
                        expired_inflight_ids=expired_ids,
                        persist_session=persist_deny,
                        handoff_head_upsert=handoff_upsert,
                    )
                    return CommitResult(
                        entry_id=entry_id,
                        seq=deny_rec.seq,
                        root_hash=root_h,
                        tip_hash=state.tip_hash,
                        state_version=state.state_version,
                        bundle_epoch=bundle_epoch,
                        decision="Deny",
                        denial_code=code.value,
                        signed_receipt=signed_rcpt,
                    )

                if is_bundle_rollback_pure(bundle_epoch, revocation_epoch, max_be, max_re):
                    return await _commit_deny(
                        DenialCode.BUNDLE_ROLLBACK_DETECTED,
                        [f"kest:invariant:{DenialCode.BUNDLE_ROLLBACK_DETECTED.value}"],
                    )

                if effect.decision != "Deny" and state.is_locked:
                    return await _commit_deny(
                        DenialCode.SESSION_LOCKED,
                        [f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
                    )

                # Claim pop_jti atomically for durable McpCall (remains burned on post-auth Deny;
                # transaction rollback releases it on NeedRetryEvalError).
                eff_pop_jti = pop_jti
                eff_pop_exp = pop_exp
                if eff_pop_jti is None and effect.consumed_pop_jti is not None:
                    eff_pop_jti, eff_pop_exp = effect.consumed_pop_jti
                if eff_pop_jti is not None and not (
                    effect.decision == "Deny"
                    and effect.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED
                ):
                    pop_expiry = max(
                        (eff_pop_exp if eff_pop_exp is not None else eff_now), eff_now + 60
                    )
                    cur_pop = await conn.execute(
                        self._q.claim_jti,
                        (agent_id, "pop", eff_pop_jti, state.session_id, pop_expiry, eff_now),
                    )
                    if (await cur_pop.fetchone()) is None:
                        return await _commit_deny(
                            DenialCode.TOKEN_ROLLBACK_DETECTED,
                            [f"kest:invariant:{DenialCode.TOKEN_ROLLBACK_DETECTED.value}"],
                        )

                if effect.decision == "Deny":
                    code = effect.denial_code or DenialCode.CEDAR_DEFAULT_DENY
                    apply_deny_state_mutations_pure(state, mutations)
                    return await _commit_deny(code, matched_rules)

                # Conditional JTI claim gate matches SQLite precedence: APPROVAL_REPLAYED
                # fires before CHINESE_WALL_CONFLICT and NeedRetryEvalError. If a later
                # check denies (CHINESE_WALL_CONFLICT / MANIFEST_CEILING_EXCEEDED), release
                # our newly claimed row-locked approval_jti; transaction rollback releases both
                # JTIs on NeedRetryEvalError.
                claimed_approval_jti: str | None = None
                claimed_approval_exp = 0
                if effect.consumed_approval_jti is not None:
                    jti_str, jti_exp = effect.consumed_approval_jti
                    claimed_approval_exp = max(jti_exp + 60, eff_now + 60)
                    cur_jti = await conn.execute(
                        self._q.claim_jti,
                        (
                            agent_id,
                            "approval",
                            jti_str,
                            state.session_id,
                            claimed_approval_exp,
                            eff_now,
                        ),
                    )
                    if (await cur_jti.fetchone()) is None:
                        return await _commit_deny(
                            DenialCode.APPROVAL_REPLAYED,
                            [f"kest:invariant:{DenialCode.APPROVAL_REPLAYED.value}"],
                        )
                    claimed_approval_jti = jti_str

                added_coi = dict(mutations.get("added_coi_locks", {}))
                if effect.decision == "Allow" and has_coi_conflict_pure(
                    state,
                    active_inflight,
                    added_coi,
                    zone_to_coi,
                    added_observed_zones=list(mutations.get("added_observed_zones", [])),
                ):
                    if claimed_approval_jti is not None:
                        await conn.execute(
                            self._q.delete_jti,
                            (
                                agent_id,
                                "approval",
                                claimed_approval_jti,
                                state.session_id,
                                claimed_approval_exp,
                            ),
                        )
                    return await _commit_deny(
                        DenialCode.CHINESE_WALL_CONFLICT,
                        [f"kest:invariant:{DenialCode.CHINESE_WALL_CONFLICT.value}"],
                    )

                if egress_or_mutation and should_retry_taint_growth_pure(
                    snapshot, state, active_inflight, eff_state_scope_id
                ):
                    raise NeedRetryEvalError

                intent_obj = (
                    json.loads(effect.intent_draft_json) if effect.intent_draft_json else {}
                )
                zone_id = intent_obj.get("zone_id")
                worst_taints = list(intent_obj.get("worst_taints", []))
                worst_zones = list(intent_obj.get("worst_zones", []))

                event_kind = "SHADOW_WOULD_DENY" if effect.decision == "ShadowAllow" else "INTENT"
                denial_str = effect.denial_code.value if effect.denial_code is not None else None
                intent_rec, root_h = self._sign_to_record(
                    state,
                    entry_signer,
                    entry_id=entry_id,
                    scope_id=scope_id,
                    event_kind=event_kind,
                    action_kind=action_kind,
                    denial_code=denial_str,
                    tool_id=tool_id,
                    zone_id=zone_id,
                    bundle_epoch=bundle_epoch,
                    manifest_digest=manifest_digest,
                    enforcement_mode=enforcement_mode,
                    matched_cedar_rule_ids=matched_rules,
                    payload_sha256=payload_sha256,
                    approval_jti=approval_jti,
                    approver_kid=approver_kid,
                    witnessed_peer=None,
                    now_utc=eff_now,
                    trace_id=trace_id,
                )

                signed_lineage: str | None = None
                if lineage_finalizer is not None:
                    live_taints = _collect_lineage_taints(
                        state.scope_taints, state.scope_parents, active_inflight, eff_state_scope_id
                    )
                    for added_t in mutations.get("added_scope_taints", {}).get(
                        eff_state_scope_id, []
                    ):
                        live_taints.add(added_t)
                    live_coi_locks = dict(state.coi_locks)
                    for grp, zone in mutations.get("added_coi_locks", {}).items():
                        live_coi_locks.setdefault(str(grp), str(zone))
                    for rec in active_inflight:
                        by_grp: dict[str, set[str]] = {}
                        for z in rec.worst_zones:
                            grp = zone_to_coi.get(z)
                            if grp is not None:
                                by_grp.setdefault(grp, set()).add(z)
                        for grp, zones in by_grp.items():
                            if len(zones) == 1 and grp not in live_coi_locks:
                                live_coi_locks[grp] = next(iter(zones))
                    signed_lineage = lineage_finalizer(
                        intent_rec.entry_sha256,
                        state.state_version + 1,
                        live_taints,
                        live_coi_locks,
                    )
                    if len(signed_lineage.encode("utf-8")) > 2048:
                        if claimed_approval_jti is not None:
                            await conn.execute(
                                self._q.delete_jti,
                                (
                                    agent_id,
                                    "approval",
                                    claimed_approval_jti,
                                    state.session_id,
                                    claimed_approval_exp,
                                ),
                            )
                        return await _commit_deny(
                            DenialCode.MANIFEST_CEILING_EXCEEDED,
                            [f"kest:invariant:{DenialCode.MANIFEST_CEILING_EXCEEDED.value}"],
                        )

                state.state_version += 1
                _apply_state_mutations(state, mutations)
                signed_rcpt: str | None = None
                if receipt_finalizer is not None:
                    signed_rcpt = receipt_finalizer(
                        state.session_id,
                        entry_id,
                        intent_rec.entry_sha256,
                        effect.decision,
                        denial_str,
                        state.is_locked,
                    )
                infl_rec = InflightIntentRecord(
                    entry_id=entry_id,
                    session_id=state.session_id,
                    scope_id=eff_state_scope_id,
                    worker_instance_id=worker_id,
                    lease_expires_at_utc=eff_now + self.lease_ttl_seconds,
                    tool_id=tool_id,
                    payload_sha256=payload_sha256,
                    worst_taints=worst_taints,
                    worst_zones=worst_zones,
                    created_at_utc=eff_now,
                )
                epoch_upsert = (
                    (max(max_be, bundle_epoch), max(max_re, revocation_epoch), eff_now)
                    if (bundle_epoch > max_be or revocation_epoch > max_re)
                    else None
                )
                await self._write_pipeline_and_ledger(
                    conn,
                    agent_id,
                    worker_id,
                    state=state,
                    records=[*indet_records, intent_rec],
                    inflight_insert=infl_rec,
                    expired_inflight_ids=expired_ids,
                    epoch_upsert=epoch_upsert,
                )
                return CommitResult(
                    entry_id=entry_id,
                    seq=intent_rec.seq,
                    root_hash=root_h,
                    tip_hash=state.tip_hash,
                    state_version=state.state_version,
                    bundle_epoch=bundle_epoch,
                    decision=effect.decision,
                    denial_code=denial_str,
                    signed_lineage=signed_lineage,
                    signed_receipt=signed_rcpt,
                )

        result = await self._run_with_retries(
            _op,
            error_code=DenialCode.LEDGER_WRITE_FAILED,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        await self._maybe_opportunistic_prune()
        return result

    async def commit_post_response(
        self,
        session_id: str,
        scope_id: str,
        intent_entry_id: str,
        outcome_entry_id: str,
        tool_id: str,
        action_kind: str,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        payload_sha256: str,
        bundle_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        zone_to_coi: dict[str, str],
        extra_parent_hashes: list[str] | None = None,
        witnessed_peer: dict[str, str] | None = None,
        receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None]
        | None = None,
        trace_id: str = "",
    ) -> CommitResult:
        agent_id = self._require_ready(entry_id=outcome_entry_id, trace_id=trace_id)
        _validate_no_nul("session_id", session_id)
        worker_id = self._worker_instance_id
        lock_to = f"{self.lock_timeout_ms}ms"
        stmt_to = f"{self.statement_timeout_ms}ms"

        async def _op(conn: Any) -> CommitResult:
            async with conn.transaction():
                # Round-Trip 1: Lock session, read post-lock clock, fence-delete inflight lease
                async with conn.pipeline():
                    c_to = await conn.execute(self._q.set_timeouts, (lock_to, stmt_to))
                    c_sess = await conn.execute(
                        self._q.select_session_for_update, (agent_id, session_id)
                    )
                    c_clk = await conn.execute(self._q.read_clock)
                    c_del = await conn.execute(
                        self._q.delete_inflight_returning, (agent_id, intent_entry_id)
                    )
                    c_infl = await conn.execute(self._q.select_inflight, (agent_id, session_id))
                    await c_to.fetchone()
                    sess_row = await c_sess.fetchone()
                    clk_row = await c_clk.fetchone()
                    del_row = await c_del.fetchone()
                    infl_rows = await c_infl.fetchall()

                if sess_row is None or del_row is None:
                    raise KestDeniedError(
                        DenialCode.EXECUTION_PERMIT_MISSING,
                        outcome_entry_id,
                        trace_id,
                        "inflight intent lease expired and reclaimed as INDETERMINATE",
                    )

                eff_now = self._resolve_now(_require_clock_row(clk_row))
                state = _row_to_stored_session(sess_row)
                state.expires_at_utc = eff_now + self.session_ttl_seconds
                await self._ensure_root_hash_if_missing(conn, agent_id, state)
                # Every remaining row in inflight_intents (other than intent_entry_id just deleted
                # by c_del) is an unresolved reservation whose worst_zones must participate in the
                # Chinese Wall check even if its lease expired before INDETERMINATE recovery ran.
                remaining_active = [
                    r
                    for r in (_row_to_inflight(x) for x in infl_rows)
                    if r.entry_id != intent_entry_id
                ]
                mutations = json.loads(effect.state_mutations_json)
                matched_rules = list(effect.matched_cedar_rule_ids)

                async def _commit_deny(code: DenialCode, rule_ids: list[str]) -> CommitResult:
                    deny_rec, root_h = self._sign_to_record(
                        state,
                        entry_signer,
                        entry_id=outcome_entry_id,
                        scope_id=scope_id,
                        event_kind="DENY",
                        action_kind=action_kind,
                        denial_code=code.value,
                        tool_id=tool_id,
                        zone_id=None,
                        bundle_epoch=bundle_epoch,
                        manifest_digest=manifest_digest,
                        enforcement_mode=enforcement_mode,
                        matched_cedar_rule_ids=rule_ids,
                        payload_sha256=payload_sha256,
                        approval_jti=None,
                        approver_kid=None,
                        witnessed_peer=witnessed_peer,
                        now_utc=eff_now,
                        trace_id=trace_id,
                        extra_parent_hashes=extra_parent_hashes,
                    )
                    signed_rcpt: str | None = None
                    if receipt_finalizer is not None:
                        signed_rcpt = receipt_finalizer(
                            state.session_id,
                            outcome_entry_id,
                            deny_rec.entry_sha256,
                            "Deny",
                            code.value,
                            state.is_locked,
                        )
                    await self._write_pipeline_and_ledger(
                        conn, agent_id, worker_id, state=state, records=[deny_rec]
                    )
                    return CommitResult(
                        entry_id=outcome_entry_id,
                        seq=deny_rec.seq,
                        root_hash=root_h,
                        tip_hash=state.tip_hash,
                        state_version=state.state_version,
                        bundle_epoch=bundle_epoch,
                        decision="Deny",
                        denial_code=code.value,
                        signed_receipt=signed_rcpt,
                    )

                if effect.decision == "Deny":
                    code = effect.denial_code or DenialCode.POST_RESPONSE_ZONE_VIOLATION
                    state.state_version += 1
                    _apply_state_mutations(state, mutations)
                    return await _commit_deny(code, matched_rules)

                if state.is_locked:
                    return await _commit_deny(
                        DenialCode.SESSION_LOCKED,
                        [f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
                    )

                added_coi = dict(mutations.get("added_coi_locks", {}))
                if effect.decision == "Allow" and has_coi_conflict_pure(
                    state,
                    remaining_active,
                    added_coi,
                    zone_to_coi,
                    added_observed_zones=list(mutations.get("added_observed_zones", [])),
                ):
                    state.state_version += 1
                    state.is_locked = True
                    return await _commit_deny(
                        DenialCode.POST_RESPONSE_ZONE_VIOLATION,
                        [f"kest:invariant:{DenialCode.POST_RESPONSE_ZONE_VIOLATION.value}"],
                    )

                state.state_version += 1
                _apply_state_mutations(state, mutations)
                event_kind = "SHADOW_WOULD_DENY" if effect.decision == "ShadowAllow" else "OUTCOME"
                denial_str = effect.denial_code.value if effect.denial_code is not None else None
                out_rec, root_h = self._sign_to_record(
                    state,
                    entry_signer,
                    entry_id=outcome_entry_id,
                    scope_id=scope_id,
                    event_kind=event_kind,
                    action_kind=action_kind,
                    denial_code=denial_str,
                    tool_id=tool_id,
                    zone_id=next(iter(added_coi.values()), None),
                    bundle_epoch=bundle_epoch,
                    manifest_digest=manifest_digest,
                    enforcement_mode=enforcement_mode,
                    matched_cedar_rule_ids=matched_rules,
                    payload_sha256=payload_sha256,
                    approval_jti=None,
                    approver_kid=None,
                    witnessed_peer=witnessed_peer,
                    now_utc=eff_now,
                    trace_id=trace_id,
                    extra_parent_hashes=extra_parent_hashes,
                )
                signed_rcpt: str | None = None
                if receipt_finalizer is not None:
                    signed_rcpt = receipt_finalizer(
                        state.session_id,
                        outcome_entry_id,
                        out_rec.entry_sha256,
                        effect.decision,
                        denial_str,
                        state.is_locked,
                    )
                await self._write_pipeline_and_ledger(
                    conn, agent_id, worker_id, state=state, records=[out_rec]
                )
                return CommitResult(
                    entry_id=outcome_entry_id,
                    seq=out_rec.seq,
                    root_hash=root_h,
                    tip_hash=state.tip_hash,
                    state_version=state.state_version,
                    bundle_epoch=bundle_epoch,
                    decision=effect.decision,
                    denial_code=denial_str,
                    signed_receipt=signed_rcpt,
                )

        result = await self._run_with_retries(
            _op,
            error_code=DenialCode.LEDGER_WRITE_FAILED,
            entry_id=outcome_entry_id,
            trace_id=trace_id,
        )
        await self._maybe_opportunistic_prune()
        return result

    async def commit_handoff_or_return(
        self,
        snapshot: SessionSnapshotData,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        entry_id: str,
        scope_id: str,
        action_kind: str,
        payload_sha256: str,
        bundle_epoch: int,
        revocation_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        zone_to_coi: dict[str, str],
        extra_parent_hashes: list[str] | None = None,
        witnessed_peer: dict[str, str] | None = None,
        trace_id: str = "",
        max_quarantined_returns: int | None = None,
        max_quarantined_return_bytes: int | None = None,
        lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
    ) -> tuple[CommitResult, Any, str | None]:
        agent_id = self._require_ready(entry_id=entry_id, trace_id=trace_id)
        _validate_no_nul("session_id", snapshot.session_id)
        worker_id = self._worker_instance_id
        lock_to = f"{self.lock_timeout_ms}ms"
        stmt_to = f"{self.statement_timeout_ms}ms"
        allow_unseen_handoff = action_kind in ("HandoffIn", "McpCall")

        async def _op(conn: Any) -> tuple[CommitResult, Any, str | None]:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(self._q.set_timeouts, (lock_to, stmt_to))
                    c_sess = await conn.execute(
                        self._q.select_session_for_update, (agent_id, snapshot.session_id)
                    )
                    c_clk = await conn.execute(self._q.read_clock)
                    c_infl = await conn.execute(
                        self._q.select_inflight, (agent_id, snapshot.session_id)
                    )
                    c_ep = await conn.execute(self._q.select_epoch, (agent_id,))
                    await c_to.fetchone()
                    sess_row = await c_sess.fetchone()
                    clk_row = await c_clk.fetchone()
                    infl_rows = await c_infl.fetchall()
                    ep_row = await c_ep.fetchone()

                eff_now = self._resolve_now(_require_clock_row(clk_row))
                state = _row_to_stored_session(sess_row) if sess_row is not None else None
                inflight_all = [_row_to_inflight(r) for r in infl_rows]
                max_be = int(ep_row[0]) if ep_row is not None else 0
                max_re = int(ep_row[1]) if ep_row is not None else 0
                is_new_session = False
                unpersisted_head: tuple[str, int, str] | None = None
                ledger_head: tuple[int, str | None] = (0, None)

                if state is None:
                    (
                        state,
                        inflight_all,
                        max_be,
                        max_re,
                        max_pw,
                        is_tomb,
                        unpersisted_head,
                        ledger_head,
                        only_hoff,
                        root_hash,
                        eff_now,
                    ) = await self._fetch_unseen_bundle(conn, agent_id, snapshot.session_id)
                    if state is None:
                        is_new_session = True
                        check_unseen_session_admission_pure(
                            snapshot.session_id,
                            eff_now,
                            is_tombstoned=is_tomb,
                            max_pruned_created_utc=max_pw,
                            session_ttl_seconds=self.session_ttl_seconds,
                            allow_unseen_handoff=allow_unseen_handoff,
                            entry_id=entry_id,
                            trace_id=trace_id,
                        )
                        state, unpersisted_head, ledger_head = hydrate_new_stored_session_pure(
                            snapshot,
                            session_ttl_seconds=self.session_ttl_seconds,
                            now_utc=eff_now,
                            unpersisted_head=unpersisted_head,
                            ledger_head=ledger_head,
                            only_handoff_denies=only_hoff,
                            root_hash=root_hash,
                            entry_id=entry_id,
                            trace_id=trace_id,
                        )
                    else:
                        if eff_now > state.expires_at_utc and not inflight_all:
                            raise KestDeniedError(
                                DenialCode.SESSION_LOCKED,
                                entry_id,
                                trace_id,
                                "session expired and sealed",
                            )
                        state.expires_at_utc = eff_now + self.session_ttl_seconds
                else:
                    if eff_now > state.expires_at_utc and not inflight_all:
                        raise KestDeniedError(
                            DenialCode.SESSION_LOCKED,
                            entry_id,
                            trace_id,
                            "session expired and sealed",
                        )
                    state.expires_at_utc = eff_now + self.session_ttl_seconds

                persist_deny = not (is_new_session and action_kind in ("HandoffIn", "McpCall"))
                await self._ensure_root_hash_if_missing(conn, agent_id, state)
                active_inflight, expired_ids, indet_records = plan_expired_lease_recovery_pure(
                    state,
                    inflight_all,
                    entry_signer,
                    now_utc=eff_now,
                    zone_to_coi=zone_to_coi,
                )
                mutations = json.loads(effect.state_mutations_json)
                matched_rules = list(effect.matched_cedar_rule_ids)

                async def _commit_deny(
                    code: DenialCode,
                    rule_ids: list[str],
                    *,
                    persist: bool,
                ) -> tuple[CommitResult, Any, str | None]:
                    deny_rec, root_h = self._sign_to_record(
                        state,
                        entry_signer,
                        entry_id=entry_id,
                        scope_id=scope_id,
                        event_kind="DENY",
                        action_kind=action_kind,
                        denial_code=code.value,
                        tool_id=None,
                        zone_id=None,
                        bundle_epoch=bundle_epoch,
                        manifest_digest=manifest_digest,
                        enforcement_mode=enforcement_mode,
                        matched_cedar_rule_ids=rule_ids,
                        payload_sha256=payload_sha256,
                        approval_jti=None,
                        approver_kid=None,
                        witnessed_peer=None,
                        now_utc=eff_now,
                        trace_id=trace_id,
                    )
                    handoff_upsert = (
                        (root_h, state.next_seq, state.tip_hash, state.expires_at_utc)
                        if not persist
                        else None
                    )
                    await self._write_pipeline_and_ledger(
                        conn,
                        agent_id,
                        worker_id,
                        state=state,
                        records=[*indet_records, deny_rec],
                        expired_inflight_ids=expired_ids,
                        persist_session=persist,
                        handoff_head_upsert=handoff_upsert,
                    )
                    return (
                        CommitResult(
                            entry_id=entry_id,
                            seq=deny_rec.seq,
                            root_hash=root_h,
                            tip_hash=state.tip_hash,
                            state_version=state.state_version,
                            bundle_epoch=bundle_epoch,
                            decision="Deny",
                            denial_code=code.value,
                        ),
                        state,
                        None,
                    )

                if is_bundle_rollback_pure(bundle_epoch, revocation_epoch, max_be, max_re):
                    return await _commit_deny(
                        DenialCode.BUNDLE_ROLLBACK_DETECTED,
                        [f"kest:invariant:{DenialCode.BUNDLE_ROLLBACK_DETECTED.value}"],
                        persist=persist_deny,
                    )

                if effect.decision == "Deny":
                    code = effect.denial_code or DenialCode.CEDAR_DEFAULT_DENY
                    apply_deny_state_mutations_pure(state, mutations)
                    return await _commit_deny(code, matched_rules, persist=persist_deny)

                if state.is_locked:
                    return await _commit_deny(
                        DenialCode.SESSION_LOCKED,
                        [f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
                        persist=persist_deny,
                    )

                if action_kind in ("HandoffIn", "McpCall") and has_coi_conflict_pure(
                    state,
                    active_inflight,
                    dict(mutations.get("added_coi_locks", {})),
                    zone_to_coi,
                    added_observed_zones=list(mutations.get("added_observed_zones", [])),
                ):
                    return await _commit_deny(
                        DenialCode.CHINESE_WALL_CONFLICT,
                        [f"kest:invariant:{DenialCode.CHINESE_WALL_CONFLICT.value}"],
                        persist=persist_deny,
                    )

                if action_kind == "ResultReturn" and exceeds_result_return_quota_pure(
                    state, mutations, max_quarantined_returns, max_quarantined_return_bytes
                ):
                    return await _commit_deny(
                        DenialCode.UPWARD_TAINT_REJECTED,
                        [f"kest:invariant:{DenialCode.UPWARD_TAINT_REJECTED.value}"],
                        persist=True,
                    )

                # Conditional PoP JTI claim gate BEFORE signing OUTCOME; released below if
                # lineage_finalizer exceeds the 2048-byte ceiling.
                claimed_pop_jti: str | None = None
                claimed_pop_exp = 0
                if effect.consumed_pop_jti is not None:
                    jti_str, jti_exp = effect.consumed_pop_jti
                    claimed_pop_exp = max(jti_exp + 60, eff_now + 60)
                    cur_jti = await conn.execute(
                        self._q.claim_jti,
                        (
                            agent_id,
                            "pop",
                            jti_str,
                            state.session_id,
                            claimed_pop_exp,
                            eff_now,
                        ),
                    )
                    if (await cur_jti.fetchone()) is None:
                        return await _commit_deny(
                            DenialCode.TOKEN_ROLLBACK_DETECTED,
                            [f"kest:invariant:{DenialCode.TOKEN_ROLLBACK_DETECTED.value}"],
                            persist=persist_deny,
                        )
                    claimed_pop_jti = jti_str

                # Sign OUTCOME without mutating state yet (so lineage_finalizer size check can DENY cleanly)
                jws, outcome_sha256, seq, parent_hashes = _sign_entry_jws(
                    state,
                    entry_signer,
                    entry_id=entry_id,
                    scope_id=scope_id,
                    event_kind="OUTCOME",
                    action_kind=action_kind,
                    denial_code=None,
                    tool_id=None,
                    zone_id=None,
                    bundle_epoch=bundle_epoch,
                    manifest_digest=manifest_digest,
                    enforcement_mode=enforcement_mode,
                    matched_cedar_rule_ids=matched_rules,
                    payload_sha256=payload_sha256,
                    approval_jti=None,
                    approver_kid=None,
                    witnessed_peer=witnessed_peer,
                    now_utc=eff_now,
                    extra_parent_hashes=extra_parent_hashes,
                )

                signed_lineage: str | None = None
                if lineage_finalizer is not None:
                    live_taints = _collect_lineage_taints(
                        state.scope_taints, state.scope_parents, active_inflight, scope_id
                    )
                    for added_t in mutations.get("added_scope_taints", {}).get(scope_id, []):
                        live_taints.add(added_t)
                    live_coi_locks = dict(state.coi_locks)
                    for grp, zone in mutations.get("added_coi_locks", {}).items():
                        live_coi_locks.setdefault(str(grp), str(zone))
                    for rec in active_inflight:
                        by_grp: dict[str, set[str]] = {}
                        for z in rec.worst_zones:
                            grp = zone_to_coi.get(z)
                            if grp is not None:
                                by_grp.setdefault(grp, set()).add(z)
                        for grp, zones in by_grp.items():
                            if len(zones) == 1 and grp not in live_coi_locks:
                                live_coi_locks[grp] = next(iter(zones))
                    signed_lineage = lineage_finalizer(
                        outcome_sha256, state.state_version + 1, live_taints, live_coi_locks
                    )
                    if len(signed_lineage.encode("utf-8")) > 2048:
                        if claimed_pop_jti is not None:
                            await conn.execute(
                                self._q.delete_jti,
                                (
                                    agent_id,
                                    "pop",
                                    claimed_pop_jti,
                                    state.session_id,
                                    claimed_pop_exp,
                                ),
                            )
                        return await _commit_deny(
                            DenialCode.MANIFEST_CEILING_EXCEEDED,
                            [f"kest:invariant:{DenialCode.MANIFEST_CEILING_EXCEEDED.value}"],
                            persist=True,
                        )

                state.state_version += 1
                _apply_state_mutations(state, mutations)
                root_h = outcome_sha256 if seq == 0 else state.root_hash
                if not root_h:
                    raise KestDeniedError(
                        DenialCode.LEDGER_WRITE_FAILED,
                        entry_id,
                        trace_id,
                        "missing root_hash for existing session chain",
                    )
                out_rec = LedgerRecord(
                    entry_id=entry_id,
                    session_id=state.session_id,
                    seq=seq,
                    parent_hashes=parent_hashes,
                    event_kind="OUTCOME",
                    denial_code=None,
                    entry_sha256=outcome_sha256,
                    jws_compact=jws,
                    created_at_utc=eff_now,
                    trace_id=_normalize_trace_id(trace_id),
                )
                state.root_hash = root_h
                state.next_seq = seq + 1
                state.tip_hash = outcome_sha256
                epoch_upsert = (
                    (max(max_be, bundle_epoch), max(max_re, revocation_epoch), eff_now)
                    if (bundle_epoch > max_be or revocation_epoch > max_re)
                    else None
                )
                await self._write_pipeline_and_ledger(
                    conn,
                    agent_id,
                    worker_id,
                    state=state,
                    records=[*indet_records, out_rec],
                    expired_inflight_ids=expired_ids,
                    epoch_upsert=epoch_upsert,
                )
                return (
                    CommitResult(
                        entry_id=entry_id,
                        seq=out_rec.seq,
                        root_hash=root_h,
                        tip_hash=state.tip_hash,
                        state_version=state.state_version,
                        bundle_epoch=bundle_epoch,
                        decision=effect.decision,
                        denial_code=None,
                    ),
                    state,
                    signed_lineage,
                )

        result = await self._run_with_retries(
            _op,
            error_code=DenialCode.LEDGER_WRITE_FAILED,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        await self._maybe_opportunistic_prune()
        return result

    async def update_epoch_watermarks(
        self,
        max_bundle_epoch: int,
        max_revocation_epoch: int,
        now_utc: int,
    ) -> None:
        agent_id = self._require_ready()
        be = _validate_nonneg_int("max_bundle_epoch", max_bundle_epoch)
        re_ = _validate_nonneg_int("max_revocation_epoch", max_revocation_epoch)
        _validate_nonneg_int("now_utc", now_utc)

        async def _op(conn: Any) -> None:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(
                        self._q.set_timeouts,
                        (f"{self.lock_timeout_ms}ms", f"{self.statement_timeout_ms}ms"),
                    )
                    cur_clk = await conn.execute(self._q.read_clock)
                    await c_to.fetchone()
                    clk_row = await cur_clk.fetchone()
                eff_now = self._resolve_now(_require_clock_row(clk_row))
                await conn.execute(
                    self._q.upsert_epoch,
                    (agent_id, be, re_, eff_now),
                )

        await self._run_with_retries(_op, error_code=DenialCode.LEDGER_WRITE_FAILED)

    async def append_entry(self, record: LedgerRecord) -> None:
        agent_id = self._require_ready(entry_id=record.entry_id)
        _validate_no_nul("session_id", record.session_id)
        worker_id = self._worker_instance_id

        async def _op(conn: Any) -> None:
            async with conn.transaction(), conn.pipeline():
                c_to = await conn.execute(
                    self._q.set_timeouts,
                    (f"{self.lock_timeout_ms}ms", f"{self.statement_timeout_ms}ms"),
                )
                await conn.execute(
                    self._q.insert_ledger,
                    (
                        record.created_at_utc,
                        record.entry_id,
                        agent_id,
                        worker_id,
                        record.session_id,
                        record.seq,
                        json.dumps(record.parent_hashes),
                        record.event_kind,
                        record.denial_code,
                        record.entry_sha256,
                        record.jws_compact,
                        _normalize_trace_id(record.trace_id),
                    ),
                )
                await c_to.fetchone()

        await self._run_with_retries(
            _op,
            error_code=DenialCode.LEDGER_WRITE_FAILED,
            entry_id=record.entry_id,
            retryable_sqlstates=_CONTENTION_SQLSTATES,
        )

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]:
        agent_id = self._require_ready()
        _validate_no_nul("session_id", session_id)
        if limit is not None and limit <= 0:
            return []

        async def _op(conn: Any) -> list[LedgerRecord]:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(
                        self._q.set_statement_timeout, (f"{self.statement_timeout_ms}ms",)
                    )
                    if limit is None:
                        cur = await conn.execute(
                            self._q.select_session_entries, (agent_id, session_id)
                        )
                    else:
                        cur = await conn.execute(
                            self._q.select_session_entries_limit,
                            (agent_id, session_id, int(limit)),
                        )
                    await c_to.fetchone()
                    rows = await cur.fetchall()
                return [_row_to_ledger(r) for r in rows]

        return await self._run_with_retries(_op, error_code=DenialCode.SESSION_STORE_UNAVAILABLE)

    async def has_entry(self, session_id: str, entry_id: str) -> bool:
        agent_id = self._require_ready()
        _validate_no_nul("session_id", session_id)
        _validate_no_nul("entry_id", entry_id)

        async def _op(conn: Any) -> bool:
            async with conn.transaction(), conn.pipeline():
                c_to = await conn.execute(
                    self._q.set_statement_timeout, (f"{self.statement_timeout_ms}ms",)
                )
                cur = await conn.execute(self._q.exists_entry, (agent_id, session_id, entry_id))
                await c_to.fetchone()
                return (await cur.fetchone()) is not None

        return await self._run_with_retries(_op, error_code=DenialCode.SESSION_STORE_UNAVAILABLE)

    async def prune_expired(self, batch_size: int = 500) -> PruneResult:
        agent_id = self._require_ready()
        bs = _validate_positive_int("batch_size", batch_size)
        lock_to = f"{self.lock_timeout_ms}ms"
        stmt_to = f"{self.statement_timeout_ms}ms"

        async def _op(conn: Any) -> tuple[PruneResult, int]:
            async with conn.transaction():
                async with conn.pipeline():
                    c_to = await conn.execute(self._q.set_timeouts, (lock_to, stmt_to))
                    c_clk = await conn.execute(self._q.read_clock)
                    await c_to.fetchone()
                    clk_row = await c_clk.fetchone()
                eff_now = self._resolve_now(_require_clock_row(clk_row))

                async with conn.pipeline():
                    c_tomb = await conn.execute(self._q.prune_tombstones, (agent_id, eff_now, bs))
                    c_hoff = await conn.execute(self._q.prune_handoffs, (agent_id, eff_now, bs))
                    c_jti = await conn.execute(self._q.prune_jtis, (agent_id, eff_now, bs))
                    c_sess = await conn.execute(self._q.prune_sessions, (agent_id, eff_now, bs))
                    tomb_rows = await c_tomb.fetchall()
                    hoff_rows = await c_hoff.fetchall()
                    jti_rows = await c_jti.fetchall()
                    sess_rows = await c_sess.fetchall()

                if sess_rows:
                    max_created_utc: int | None = None
                    async with conn.pipeline():
                        for s_row in sess_rows:
                            sid = str(s_row[0])
                            tomb_exp, wm_candidate = compute_tombstone_expiry_pure(
                                sid,
                                eff_now,
                                session_ttl_seconds=self.session_ttl_seconds,
                                custom_tombstone_ttl_seconds=self.custom_tombstone_ttl_seconds,
                            )
                            if wm_candidate is not None:
                                max_created_utc = (
                                    wm_candidate
                                    if max_created_utc is None
                                    else max(max_created_utc, wm_candidate)
                                )
                            await conn.execute(
                                self._q.upsert_tombstone, (agent_id, sid, eff_now, tomb_exp)
                            )
                        if max_created_utc is not None:
                            await conn.execute(
                                self._q.upsert_pruned_watermark,
                                (agent_id, max_created_utc, eff_now),
                            )

                counts = (len(sess_rows), len(tomb_rows), len(jti_rows), len(hoff_rows))
                result = PruneResult(
                    sessions_pruned=counts[0],
                    tombstones_pruned=counts[1],
                    jtis_pruned=counts[2],
                    handoff_heads_pruned=counts[3],
                    has_more=any(c == bs for c in counts),
                )
                return result, eff_now

        result, eff_now = await self._run_with_retries(
            _op, error_code=DenialCode.LEDGER_WRITE_FAILED
        )
        self._last_prune_at_utc = eff_now
        self._last_prune_monotonic = time.monotonic()
        if self._telemetry is not None:
            self._telemetry.record_postgres_pruned_rows("session_state", result.sessions_pruned)
            self._telemetry.record_postgres_pruned_rows(
                "session_tombstones", result.tombstones_pruned
            )
            self._telemetry.record_postgres_pruned_rows("consumed_jtis", result.jtis_pruned)
            self._telemetry.record_postgres_pruned_rows(
                "unpersisted_handoff_heads", result.handoff_heads_pruned
            )
        return result


__all__ = ["PostgresCoalescedStore"]
