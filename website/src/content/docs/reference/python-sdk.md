---
title: Python SDK (kest_runtime)
description: Complete API reference for KestRuntime, BundleRing, KestSession, stores, permits, and errors.
---

The `kest-runtime` package is a pure backend Python SDK (`>=3.11,<3.16`) with zero CLI or development dependencies.

> **Installation:** Install via the top-level meta-package (`pip install kest` or `"kest[fastapi,mcp,langgraph,postgres]"`) or directly via `pip install kest-runtime` (`"kest-runtime[postgres]"` for `PostgresCoalescedStore`). All top-level symbols below export identically from both `from kest import ...` and `from kest_runtime import ...`, while framework adapters import from `kest_runtime.adapters.*`. `PostgresCoalescedStore` is lazily imported so base installs remain free of `psycopg`.

## Package Exports (`kest_runtime`)

```python
from kest_runtime import (
    ArchiveSink,
    BundleRing,
    CoalescedCommitCoordinator,
    CommitCoordinator,
    CommitResult,
    DenialCode,
    EntrySigner,
    ExecutionPermit,
    IdentityVerifier,
    InMemoryCoalescedStore,
    InflightIntentRecord,
    KestDeniedError,
    KestRuntime,
    KestSession,
    KestTelemetry,
    LedgerLogRecord,
    LedgerLogSink,
    LedgerRecord,
    LedgerSignInput,
    LineageStore,
    LocalKeyPopVerifier,
    OtelLogExporterSink,
    OtlpHttpJsonLogSink,
    PermitState,
    PostgresCoalescedStore,  # Lazy export; requires kest[postgres] / kest-runtime[postgres]
    PruneResult,
    ResponseGateResult,
    RotationConfig,
    SegmentArtifact,
    SegmentSigner,
    SessionSnapshotData,
    SessionStateStore,
    SignerConfig,
    SqliteCoalescedStore,
    TailerConfig,
    ToolCallPermitContext,
    ToolSpec,
    freeze_initial_tools,
    get_active_permit,
)
```

---

## `KestRuntime`

Primary production SDK entrypoint coordinating signed bundle evaluation, session state persistence, ExecutionPermit issuance, and cross-hop handoffs.

### `KestRuntime.from_bundle(...)`

```python
@classmethod
def from_bundle(
    cls,
    trust_bundle_json: str,
    manifest_jws: str,
    policy_jws: str,
    *,
    agent_id: str,
    workload_signer: SignerConfig,
    ledger_signer: SignerConfig,
    coordinator: CommitCoordinator,
    identity_verifier: IdentityVerifier | None = None,
    previous_manifest_jws: str | None = None,
    previous_policy_jws: str | None = None,
    clock: Callable[[], int] | None = None,
    worker_instance_id: str = "kest-worker",
    max_concurrent_response_buffer_bytes: int = 33_554_432,
    telemetry: KestTelemetry | None = None,
    bind_store_identity: bool = True,
) -> KestRuntime
```

Verifies `manifest_jws` and `policy_jws` against `trust_bundle_json`, checks `agent_id` charter existence via `CompiledBundle.charter_effective_limits_json(agent_id)`, and raises `KestDeniedError` fail-closed on invalid signatures, expired bundles, or epoch rollback (`BUNDLE_ROLLBACK_DETECTED`). When `bind_store_identity=True` (default), binds the coordinator store's `agent_id`, `worker_instance_id`, `clock`, and `segment_signer`; pass `bind_store_identity=False` on in-process child `KestRuntime` instances that share a parent's `SqliteCoalescedStore` so store ownership stays bound to the parent workload.

### `reload_bundle(manifest_jws, policy_jws)`

Atomically compiles a newer bundle and rotates `self.ring` without dropping active sessions (`self.ring.rotate(...)`). Rejects stale `bundle_epoch` or `revocation_epoch` rollbacks.

### `new_session(session_id: str | None = None) -> KestSession`

Creates a fresh `KestSession` (defaulting `scope_id="root"`, or generating a time-encoded ID `sess-<unix_sec_10d>-<rand32>` using `self.clock()` for O(1) expired-session sealing). Allocate sessions just-in-time before first use rather than pre-allocating unused handles across TTL boundaries.

### `guard(...)` (Async Context Manager)

```python
@asynccontextmanager
async def guard(
    self,
    session: KestSession,
    tool_id: str,
    args: dict[str, Any],
    *,
    target_aud: str = "local",
    normalized_request_sha256: str | None = None,
    approval_jws: str | None = None,
) -> AsyncIterator[ExecutionPermit]
```

1. Evaluates Stage 1A/1B kernel invariants and Stage 2 Cedar rules atomically with session state.
2. Raises `KestDeniedError` on any denial before yielding.
3. Enters `active_permit_scope(permit)` and yields `ExecutionPermit`.
4. Retires the permit in `finally`; if the body succeeded and `permit.inspect_response(...)` was not called manually, commits an empty `b""` response inspection automatically.

### Multi-Hop Delegation Methods

```python
async def handoff_out(
    self,
    session: KestSession,
    *,
    child_scope_id: str,
    subject_agent_id: str | None = None,
    ephemeral_bounds: dict[str, Any] | None = None,
) -> str  # Returns signed lineage_jws

async def handoff_in(
    self,
    *,
    target_aud: str,
    request_sha256: str,
    lineage_jws: str,
    pop_jws: str,
) -> KestSession

async def result_return(
    self,
    child_session: KestSession,
    *,
    parent_scope_id: str,
    quarantine_schema_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> None
```

### `KestRuntime.__init__(...)`

Same keyword-only parameters as `from_bundle(...)` except accepting a pre-compiled `ring: BundleRing` instead of `(trust_bundle_json, manifest_jws, policy_jws, previous_manifest_jws, previous_policy_jws)`.

### `freeze_initial_tools(...)`

- Method: `def freeze_initial_tools(self, session: KestSession, tools: Sequence[ToolSpec]) -> tuple[ToolSpec, ...]` — snapshots and pins tool schemas registered on `session` intersecting with `agent_allowed_tools[self.agent_id]`.
- Standalone top-level export: `def freeze_initial_tools(session: KestSession, tools: Sequence[ToolSpec], allowed_tools: Sequence[str] | None = None) -> tuple[ToolSpec, ...]`.

---

## `KestSession`, `SignerConfig`, `ToolSpec`

```python
@dataclass(frozen=True)
class SignerConfig:
    kid: str
    alg: str  # "EdDSA" or "ES256"
    private_pkcs8_pem: str
    issuer_id: str | None = None

@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str = ""
    parameters: dict[str, object] = field(default_factory=dict)

@dataclass
class KestSession:
    session_id: str
    scope_id: str = "root"
    frozen_tools: tuple[ToolSpec, ...] | None = None
    trace_id: str | None = None
    pinned_manifest_digest: str | None = None
```

---

## `ExecutionPermit` & `get_active_permit()`

- `get_active_permit() -> ExecutionPermit | None`: retrieves the permit bound to the current `ContextVar` inside an active `async with runtime.guard(...)` block.
- Properties/attributes: `permit.spec`, `permit.entry_id`, `permit.trace_id`, `permit.manifest_digest: str`, `permit.is_two_phase: bool`, `permit.state: PermitState` (`PermitState.ISSUED` / `DISPATCHING` / `RETIRED`), `permit.response_inspected: bool`, `permit.response_outcome_committed: bool`.
- `permit.is_active_issued() -> bool`: returns `True` iff intent is flushed and state is `PermitState.ISSUED`.
- `permit.mark_intent_flushed(entry_id: str) -> None`: records write-ahead `INTENT` durability for `entry_id` before dispatch.
- `permit.transition_dispatching() -> None`: transitions `ISSUED` -> `DISPATCHING` once intent is flushed.
- `permit.mark_response_outcome_committed() -> None`: marks the response outcome as committed.
- `await permit.inspect_response(response_bytes: bytes) -> ResponseGateResult`: retires the permit if not already retired, commits response taints, response size checks (`RESPONSE_SIZE_EXCEEDED`), and two-phase COI zone scans (`POST_RESPONSE_ZONE_VIOLATION`, `UNTAGGED_MULTITENANT_RESPONSE`) directly to the ledger.
- `permit.retire() -> None`: marks permit retired on block exit (`PermitState.ISSUED` / `PermitState.DISPATCHING` -> `PermitState.RETIRED`).

---

## `BundleRing`

Two-slot immutable `CompiledBundle` manager supporting zero-downtime epoch rotation:
- `__init__(trust_bundle_json: str, current: CompiledBundle, current_meta: BundleMetadata, previous: CompiledBundle | None = None, previous_meta: BundleMetadata | None = None) -> None`
- `rotate(new_bundle: CompiledBundle, new_meta: BundleMetadata) -> None`: rejects rollback; preserves `previous` only if `revocation_epoch` has not incremented.
- `select_for_digest(manifest_digest: str) -> tuple[CompiledBundle, BundleMetadata] | None`: selects matching `current` or grace-window `previous` bundle.

---

## `SqliteCoalescedStore`, `PostgresCoalescedStore` & `InMemoryCoalescedStore`

### `SqliteCoalescedStore`

Production single-host SQLite WAL store implementing `SessionStateStore` and `LineageStore` (supports optional Whole-DB Generation Rotation, verified archival, online backups, and async SIEM tailing):

```python
class SqliteCoalescedStore:
    def __init__(
        self,
        db_path: str | Path,
        *,
        worker_instance_id: str | None = None,  # defaults to "sqlite-worker"
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
        synchronous: Literal["NORMAL", "FULL"] = "NORMAL",
        rotation: RotationConfig | None = None,
        archive_sink: ArchiveSink | None = None,
        segment_signer: SegmentSigner | None = None,
        agent_id: str | None = None,
        clock: Callable[[], int] | None = None,
        custom_tombstone_ttl_seconds: int = 604_800,
        max_unpersisted_handoff_heads: int = 10_000,
        max_tombstone_rows: int = 100_000,
        telemetry: KestTelemetry | None = None,
        log_sink: LedgerLogSink | None = None,
        tailer_config: TailerConfig | None = None,
    ) -> None
```

#### Lifecycle, Identity & Operational Methods

| Method | Signature / Returns | Description |
| :--- | :--- | :--- |
| `initialize()` | `async def initialize() -> None` | Opens DB (or `<db_path>.segments/` + exclusive `.kest.lock` when `rotation` is set), runs additive `PRAGMA user_version` migrations, recovers crashed rotations, and starts `ArchiveWorker` / `LedgerTailer` tasks. |
| `configure_identity(...)` | `def configure_identity(agent_id: str, worker_instance_id: str \| None = None, clock: Callable[[], int] \| None = None) -> None` | Thread-safe identity/clock wiring invoked automatically by `KestRuntime`. Explicitly set `worker_instance_id` or `clock` on `SqliteCoalescedStore.__init__` always takes precedence. |
| `set_segment_signer(...)` | `def set_segment_signer(signer: SegmentSigner) -> None` | Thread-safe wiring for the `JWS_TYP_SEGMENT_META` signer (invoked automatically by `KestRuntime` via `make_segment_signer(ledger_signer)`). |
| `rotate_now(...)` | `async def rotate_now(*, now_utc: int \| None = None) -> int` | Forces Whole-DB Generation Rotation on the writer thread and returns the new active generation number. Fails closed (`LEDGER_WRITE_FAILED`) if `segment_signer` or `agent_id` is unset. |
| `acknowledge_archived(...)` | `async def acknowledge_archived(generation: int, expected_sha256: str) -> bool` | Unlinks a sealed segment uploaded by an external shipper/sidecar after verifying SHA-256 and draining active readers. Rejects active/unsealed generations; returns `False` idempotently if already unlinked. |
| `backup_live_state(...)` | `async def backup_live_state(dest_path: str \| Path, *, pages_per_step: int = 128) -> dict[str, Any]` | Non-blocking SQLite online backup (`DELETE` mode, fsynced, atomic replace, plus `<dest_path>.current.json` sidecar when rotation is enabled). Returns `sha256`, `generation`, `store_id`, `size_bytes`, `active_sessions`, `max_bundle_epoch`, `max_revocation_epoch`. |
| `health_status()` | `def health_status() -> dict[str, Any]` | Synchronous, non-blocking 14-key operational snapshot for `/readyz` probes (never liveness probes): `pressure_state`, `disk_bytes`, `superseded_db_bytes`, `soft_max_disk_bytes`, `max_disk_bytes`, `active_generation`, `unarchived_segments`, `oldest_unarchived_age_seconds`, `last_archive_error`, `last_rotation_error`, `rotation_deferred_reason`, `tailer_lag_entries`, `tailer_last_error`, `tailer_skipped_segments`. |
| `check_readiness()` | `async def check_readiness() -> bool` | Side-effect-free readiness probe for `/readyz`; returns `False` without creating files or running DDL before `initialize()`, while closing/closed, or while a cutover is pending. |
| `prune_expired(...)` | `async def prune_expired(batch_size: int = 500) -> PruneResult` | Deletes a bounded batch of expired hot-state rows, writes tiered `session_tombstones`, and advances monotonic `epoch_watermarks.max_pruned_created_utc`. |
| `read_session_entries(...)` | `async def read_session_entries(session_id: str, limit: int \| None = None) -> list[LedgerRecord]` | Reads a session's ledger entries ordered by `seq ASC` across all surviving local `gen-*.db` segments plus the active DB, honoring `limit`. |
| `close(...)` | `async def close(timeout_seconds: float = 10.0) -> None` | Stops and drains background `ArchiveWorker`/`LedgerTailer` tasks, checkpoints WAL, closes SQLite and any owned HTTP client, and releases `.kest.lock`. |

### `PostgresCoalescedStore` & `PruneResult`

Stateless multi-replica PostgreSQL `14+` store implementing `SessionStateStore` and `LineageStore` (requires `kest[postgres]` / `kest-runtime[postgres]`, installing `psycopg[binary,pool]>=3.2`). Executes **zero DDL** at runtime; provision tables out-of-band via `kest db schema --backend postgres`.

```python
@dataclass(frozen=True)
class PruneResult:
    sessions_pruned: int
    tombstones_pruned: int
    jtis_pruned: int
    handoff_heads_pruned: int
    has_more: bool

class PostgresCoalescedStore:
    def __init__(
        self,
        pool: AsyncConnectionPool,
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
    ) -> None
```

Use `PostgresCoalescedStore.from_conninfo(conninfo, *, schema="kest", min_size=0, max_size=10, max_lifetime=600.0, pool_timeout=5.0, pool_kwargs=None, ...)` for DSN-managed pools (`owns_pool=True`, enforces `prepare_threshold=None` for transaction-mode poolers such as PgBouncer, Supavisor, and RDS Proxy), or inject a caller-owned `AsyncConnectionPool` (`owns_pool=False`) for IAM/OAuth token rotation.

| Method | Signature / Returns | Description |
| :--- | :--- | :--- |
| `initialize()` | `async def initialize() -> None` | Opens an owned pool if needed, validates PostgreSQL `>= 14` and `kest_schema_version == 1`, and fails closed with scrubbed errors if unprovisioned or mismatched. |
| `configure_identity(...)` | `def configure_identity(agent_id: str, worker_instance_id: str \| None = None, clock: Callable[[], int] \| None = None) -> None` | Binds single `agent_id` ownership (rejects rebinding to a different `agent_id` with `ValueError`). |
| `check_readiness()` | `async def check_readiness() -> bool` | Executes a lightweight schema-version query for `/readyz` probes (scrubs error details into `health_status()["last_error"]`). |
| `health_status()` | `def health_status() -> dict[str, Any]` | Synchronous snapshot (`backend`, `initialized`, `closed`, `owns_pool`, `schema`, `agent_id`, `last_prune_at_utc`, `last_error`, `pool_stats`). |
| `prune_expired(...)` | `async def prune_expired(batch_size: int = 500) -> PruneResult` | Deletes expired hot-state rows using `FOR UPDATE SKIP LOCKED`, writes tiered `session_tombstones`, and advances monotonic `pruned_watermarks.max_pruned_created_utc`. |
| `get_epoch_watermarks()` | `async def get_epoch_watermarks() -> tuple[int, int]` | Reads shared `(max_bundle_epoch, max_revocation_epoch)` for anti-rollback enforcement. |
| `close(...)` | `async def close(timeout_seconds: float = 10.0) -> None` | Rejects new operations immediately and closes an owned pool with the given timeout; leaves `closed=False` if closing times out or is cancelled so callers can retry. |

### `InMemoryCoalescedStore`

Deterministic test store implementing `SessionStateStore` and `LineageStore` with full parity for expired-session sealing, tiered tombstones, and unpersisted handoff heads:

```python
class InMemoryCoalescedStore:
    def __init__(
        self,
        *,
        worker_instance_id: str = "mem-worker",
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
        custom_tombstone_ttl_seconds: int = 604_800,
        max_unpersisted_handoff_heads: int = 10_000,
        max_tombstone_rows: int = 100_000,
    ) -> None
```

> **Breaking API Notes for Custom Integrations:**
> 1. **Single-`agent_id` store ownership:** Binding a second distinct `agent_id` to an already-configured `SqliteCoalescedStore` or `PostgresCoalescedStore` (via `configure_identity()` or constructor vs. persisted `segment_meta.agent_id` on SQLite) raises `ValueError` by default. Separate services must instantiate a dedicated store instance per `agent_id` (multiple `PostgresCoalescedStore` instances may share the same injected `AsyncConnectionPool`); in-process child `KestRuntime` instances sharing a parent's `SqliteCoalescedStore` pass `bind_store_identity=False`.
> 2. **Widened `SessionStateStore.get_snapshot(...)`:** `SessionStateStore.get_snapshot` now accepts optional keyword arguments `session_ttl_seconds: int | None = None` and `allow_unseen_handoff: bool = False` (passed with `allow_unseen_handoff=True` during `HandoffIn`). Any custom or mock `SessionStateStore` implementation must accept these keyword parameters.

---

## Rotation & Archival Types

### `RotationConfig`

```python
@dataclass(frozen=True)
class RotationConfig:
    segment_max_bytes: int = 64 * 1024 * 1024
    segment_max_entries: int = 100_000
    segment_max_age_seconds: int = 3_600
    soft_max_disk_bytes: int = 768 * 1024 * 1024
    max_disk_bytes: int = 1_024 * 1024 * 1024
    drain_headroom_bytes: int = 16 * 1024 * 1024
    disk_check_interval_commits: int = 32
    archive_retry_base_seconds: float = 1.0
    archive_retry_max_seconds: float = 60.0
    store_id: str | None = None
```

Validates positive finite bounds, `2 * segment_max_bytes <= soft_max_disk_bytes < max_disk_bytes`, `archive_retry_base_seconds <= archive_retry_max_seconds`, and (when provided) `store_id` matching `^[A-Za-z0-9._-]{1,64}$` (rejecting `"."`, `".."`, and trailing `"."`).

### `SegmentArtifact`, `ArchiveSink` & `SegmentSigner`

```python
@dataclass(frozen=True)
class SegmentArtifact:
    generation: int
    local_path: Path
    archive_name: str
    sha256: str
    size_bytes: int
    entry_count: int
    agent_id: str
    worker_instance_id: str
    store_id: str
    min_created_at_utc: int | None
    max_created_at_utc: int | None
    sealed_at_utc: int
    seal_jws: str

class ArchiveSink(Protocol):
    async def archive_segment(self, artifact: SegmentArtifact) -> bool: ...

SegmentSigner = Callable[[dict[str, Any]], str]
```

`ArchiveSink.archive_segment` must be idempotent keyed by `(artifact.archive_name, artifact.sha256)` and return `True` only after remote durability is confirmed.

---

## Async SIEM Tailing & OTLP Log Sinks

### `TailerConfig`, `LedgerLogRecord` & `LedgerLogSink`

```python
@dataclass(frozen=True)
class TailerConfig:
    batch_size: int = 100
    poll_interval_seconds: float = 0.5
    cursor_flush_interval_seconds: float = 1.0
    retry_base_seconds: float = 1.0
    retry_max_seconds: float = 60.0

@dataclass(frozen=True)
class LedgerLogRecord:
    generation: int
    rowid: int
    entry_id: str
    session_id: str
    seq: int
    event_kind: str
    denial_code: str | None
    entry_sha256: str
    jws_compact: str
    trace_id: str | None
    agent_id: str
    worker_instance_id: str
    store_id: str
    created_at_utc: int

class LedgerLogSink(Protocol):
    @property
    def name(self) -> str: ...
    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool: ...
```

### `OtlpHttpJsonLogSink`

Zero-extra-dependency OTLP/HTTP JSON log exporter reusing `httpx`:

```python
class OtlpHttpJsonLogSink:
    def __init__(
        self,
        endpoint: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 5.0,
        allow_insecure_http: bool = False,
        name: str = "otlp-http-json",
        client: httpx.AsyncClient | None = None,
    ) -> None

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool
    async def aclose(self) -> None
```

Normalizes `/v1/logs`, rejects non-loopback `http://` endpoints unless `allow_insecure_http=True`, calls `client.stream("POST", ...)` with `follow_redirects=False` and `json=payload` to enforce a streaming `1 MiB` response-body cap, and returns `True` only on HTTP `2xx` with empty body or valid JSON where `partialSuccess` is absent/`null` or an object whose `rejectedLogRecords` is absent/`null`, non-`bool` integer `0`, or a zero-digit string (e.g. `"0"`). Enters `internal_io_scope()` and closes the client on `aclose()` only when `client is None`.

### `OtelLogExporterSink`

Adapter wrapping a caller-supplied OpenTelemetry `LogExporter`-compatible object without requiring `opentelemetry-sdk` in `kest-runtime`:

```python
class OtelLogExporterSink:
    def __init__(
        self,
        exporter: Any,
        *,
        name: str = "otel-log-exporter",
    ) -> None

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool
```

Translates batches into `opentelemetry.sdk.logs.ReadableLogRecord` (falling back to legacy `opentelemetry.sdk._logs.ReadableLogRecord`) when `opentelemetry-sdk` is installed (or a compatible duck-typed shim otherwise) and invokes synchronous `exporter.export(batch)` via `asyncio.to_thread(...)` outside `internal_io_scope()`.

---

## `KestTelemetry`

OpenTelemetry span and metric emitter (`kest.runtime`) with zero payload or secret leakage:

```python
class KestTelemetry:
    def __init__(
        self,
        *,
        tracer_provider: TracerProvider | None = None,
        meter_provider: MeterProvider | None = None,
    ) -> None
```

### Methods

- `start_eval_span() -> Iterator[tuple[Span, str]]`: context manager yielding `(span, trace_id)` on span `"kest.evaluate"` (`"0" * 32` when no active trace context).
- `annotate_eval_span(span: Span, *, entry_id: str, root_hash: str, tip_hash: str, manifest_id: str, bundle_epoch: int, session_seq: int, event_kind: str, decision: str, denial_code: str | None, enforcement_mode: str, direction: str, kernel_eval_ms: float | None = None, store_commit_ms: float | None = None, quarantine_outcome: str | None = None, store_backend: str = "") -> None`: sets the 10 mandatory `kest.*` span attributes (`kest.entry_id`, `kest.root_hash`, `kest.tip_hash`, `kest.manifest_id`, `kest.bundle_epoch`, `kest.session_seq`, `kest.event_kind`, `kest.decision`, `kest.denial_code`, `kest.enforcement_mode`) plus optional `kest.store_backend`, increments `kest_decisions_total`, updates `kest_bundle_epoch_current`, and records eval/commit histograms and optional `quarantine_outcome`.
- `annotate_aborted_eval_span(span: Span, *, entry_id: str, denial_code: str, event_kind: str, direction: str, enforcement_mode: str, manifest_id: str = "", bundle_epoch: int | None = None, root_hash: str = "", tip_hash: str = "", session_seq: int = 0, store_backend: str = "") -> None`: records pre-commit/store-aborted denials (such as `SESSION_LOCKED` or `LEDGER_WRITE_FAILED`) with `kest.decision = "Deny"`, optional `kest.store_backend`, and increments `kest_decisions_total` without dropping the denial code.
- `record_store_error(store_name: str) -> None`: increments `kest_store_errors_total{store}`.
- `record_reclaimed_late_arrival(store_name: str) -> None`: increments `kest_lease_reclaimed_late_arrivals_total{store}`.
- `record_postgres_pool_wait(duration_ms: float) -> None`: records `kest_postgres_pool_wait_duration_ms{store="postgres"}`.
- `record_postgres_tx_retry(sqlstate: str) -> None`: increments `kest_postgres_tx_retries_total{store="postgres", sqlstate}`.
- `record_postgres_pruned_rows(table: str, count: int) -> None`: increments `kest_postgres_pruned_rows_total{store="postgres", table}` when `count > 0`.
- `record_ledger_disk_state(*, disk_bytes: int, pressure_state: int, unarchived_segments: int, oldest_unarchived_age_seconds: float) -> None`: updates Phase A disk gauges (`pressure_state`: `0` = ok, `1` = soft_warn, `2` = hard_blocked).
- `record_ledger_rotation() -> None` / `record_ledger_archive_attempt(*, outcome: str, duration_ms: float) -> None`: increments rotation and archive attempt/duration metrics.
- `record_otlp_tailer_state(*, lag_entries: int, error_delta: int = 0, skipped_segments_delta: int = 0) -> None`: updates Phase B SIEM tailer lag, error, and skipped-segment metrics.

### Emitted Metrics (Bounded Cardinality)

- **Core (6):** `kest_kernel_eval_duration_ms`, `kest_store_commit_duration_ms`, `kest_decisions_total`, `kest_quarantine_returns_total`, `kest_bundle_epoch_current`, `kest_store_errors_total`
- **Ledger Lifecycle — Phase A (7):** `kest_ledger_disk_bytes`, `kest_ledger_disk_pressure_state`, `kest_ledger_unarchived_segments`, `kest_ledger_oldest_unarchived_age_seconds`, `kest_ledger_rotations_total`, `kest_ledger_archive_attempts_total`, `kest_ledger_archive_duration_ms`
- **SIEM Tailer — Phase B (3):** `kest_otlp_tailer_lag_entries`, `kest_otlp_tailer_errors_total`, `kest_otlp_tailer_skipped_segments_total`
- **PostgreSQL & Lease Recovery (4):** `kest_postgres_pool_wait_duration_ms`, `kest_postgres_tx_retries_total`, `kest_postgres_pruned_rows_total`, `kest_lease_reclaimed_late_arrivals_total`

---

## `KestDeniedError`

```python
class KestDeniedError(Exception):
    llm_message: Literal["CAPABILITY_UNAVAILABLE"] = "CAPABILITY_UNAVAILABLE"
    code: DenialCode
    entry_id: str
    trace_id: str
    detail: str
```

`llm_message` is a string attribute set to the fixed capability-safe constant `"CAPABILITY_UNAVAILABLE"` so raw policy details or zone names are never leaked into LLM context prompts.
