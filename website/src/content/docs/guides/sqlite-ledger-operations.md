---
title: SQLite Ledger Operations, Rotation & SIEM Export
description: Run SqliteCoalescedStore on single-host local disks or ReadWriteOnce PVCs with BEGIN IMMEDIATE serialization, CHECK constraints, Whole-DB Generation Rotation, verified archival, online backups, /readyz probes, and async OTLP SIEM tailing.
---

`SqliteCoalescedStore` is Kest's **Tier 1 single-writer local-disk store**. It runs entirely in-process with zero external database dependencies—ideal for local development, CLI/desktop/edge agents, single-VM daemons, and isolated `replicas: 1` pod-pinned workers.

> **Quickstart (TL;DR)**
> 1. Install `uv add kest` (or lean `uv add kest-runtime` for production containers).
> 2. Create `SqliteCoalescedStore("/data/kest.db", synchronous="FULL")` on local disk or a `ReadWriteOnce` block PVC (`replicas: 1`).
> 3. Call `await store.initialize()` (no external DDL step required).
> 4. Wrap in `KestRuntime.from_bundle(..., coordinator=CoalescedCommitCoordinator(store))` and add `RotationConfig` + `ArchiveSink` for bounded PVC usage.
> 5. Wire `/readyz` to `check_readiness()` and `pressure_state != "hard_blocked"`, and drain cleanly with `await store.close(timeout_seconds=10.0)`.

> **Deciding between backends?** See [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/) for the decision flowchart, shared coalesced-store guarantees, and migration checklist. For multi-replica stateless `Deployment`s, Cloud Run, ECS, or shared MCP servers, use [`PostgresCoalescedStore`](/guides/postgres-deployments/).

---

## 1. How `SqliteCoalescedStore` Works

`SqliteCoalescedStore` writes both hot mutable security state and the append-only signed audit ledger into one SQLite Write-Ahead Logging (WAL) database (or a rotated directory of sealed segments), serialized through one dedicated worker thread (`ThreadPoolExecutor(max_workers=1)`).

```text
  KestRuntime calls
        │
        ▼
  ThreadPoolExecutor(max_workers=1) + asyncio.Lock
        │   • BEGIN IMMEDIATE for writes (busy_timeout = 5000 ms)
        │   • BEGIN DEFERRED for multi-query read snapshots
        │   • PRAGMA journal_mode = WAL, foreign_keys = ON, recursive_triggers = ON
        │   • Exclusive OS lock: <db_path>.segments/.kest.lock (when rotation enabled)
        ▼
  Active DB (kest.db or gen-NNNNNN.db)
        ├── Hot state: session_state, inflight_intents, consumed_jtis,
        │              epoch_watermarks, session_tombstones, unpersisted_handoff_heads
        ├── Ops state: segment_meta (singleton), tailer_cursor
        └── Append-only audit log: ledger_entries (UNIQUE(session_id, seq))
```

### Schema & Built-in Integrity Guards

`await store.initialize()` creates 9 tables, runs additive `PRAGMA user_version = 1` migrations (including `root_hash` backfill), and installs 6 triggers:

| Table | Primary Key / Unique | Role & Guards |
| :--- | :--- | :--- |
| `session_state` | `(session_id)` | Live session taints, Conflict of Interest (COI) locks, pinned bundle digest/epoch, `root_hash`, `CHECK (>= 0)` on `state_version`, `next_seq`, `pinned_bundle_epoch`, and quarantine counters. |
| `unpersisted_handoff_heads` | `(session_id)` | Chain heads for denied unseen `HandoffIn` attempts (`next_seq >= 0`, capped at `max_unpersisted_handoff_heads`). |
| `consumed_jtis` | `(kind, jti)` | Single-use `pop` and `approval` JWT ID (JTI) replay guards (`CHECK (kind IN ('pop', 'approval'))`). |
| `epoch_watermarks` | `(singleton_id = 1)` | Monotonic `max_bundle_epoch`, `max_revocation_epoch`, `updated_at_utc`, and `max_pruned_created_utc` (all `CHECK (>= 0)` on fresh DBs, plus `CHECK (max_pruned_created_utc >= 0)` on migrated DBs). |
| `inflight_intents` | `(entry_id)` | Active two-phase `PreCallIntent` leases with worst-case taints/zones. |
| `session_tombstones` | `(session_id)` | Sealed expired-session markers (monotonic `expires_at_utc`, preserves `sealed_at_utc` on shorter conflicts, capped at `max_tombstone_rows`). |
| `segment_meta` | `(singleton_id = 1)` | Segment identity, chain pointer (`prev_segment_sha256`), Merkle entries digest, and `seal_jws` (`JWS_TYP_SEGMENT_META`). |
| `tailer_cursor` | `(sink_name)` | Persisted `(last_generation, last_rowid)` checkpoint for async `LedgerTailer`. |
| `ledger_entries` | `(entry_id)`, `UNIQUE(session_id, seq)` | Append-only signed JSON Web Signature (JWS) audit ledger (`CHECK (seq >= 0)`). |

Triggers block post-seal inserts (`ledger_entries_no_insert_after_seal`), row mutations/deletions (`ledger_entries_no_update`, `ledger_entries_no_delete`), duplicate `segment_meta` rows (`segment_meta_singleton_insert`), deletions (`segment_meta_no_delete`), and edits after sealing (`segment_meta_no_update_after_seal`).

When `rotation` is enabled with `db_path="/data/kest.db"`, Kest manages a sibling directory `/data/kest.db.segments/`:

- `.kest.lock` — Exclusive OS advisory lock acquired on `initialize()` (`SESSION_STORE_UNAVAILABLE` if another process holds the directory). Never unlinked on POSIX.
- `CURRENT` — Atomically replaced JSON pointer (`schema_version`, `active_generation`, `active_file`, `store_id`).
- `gen-NNNNNN.db` — Only the active generation uses `WAL` mode; every sealed older generation is checkpointed (`wal_checkpoint(TRUNCATE)`), switched to `journal_mode = DELETE`, and signed with `JWS_TYP_SEGMENT_META` (`application/kest-segment-meta+jws`).

> **Upgrading from a single-file `kest.db`:** On first startup with `RotationConfig`, Kest copies the pre-existing `kest.db` via SQLite's online backup API into `<db_path>.segments/gen-000001.db` without mutating the original file. The untouched rollback file is excluded from the rotation-blocking quota and reported separately in `health_status()["superseded_db_bytes"]`; remove it after verifying the upgrade.

---

## 2. Installation, Provisioning & Durability Setup

### Install

```bash
# Full meta-package (includes CLI + runtime):
uv add kest

# Lean production container (runtime SDK only, zero CLI/dev deps):
uv add kest-runtime
```

No external schema step (DDL, data definition language) is required: `await store.initialize()` creates and migrates the database automatically.

### Production PVC & Kubernetes `StatefulSet` Rules

1. **Use `StatefulSet` (or `Deployment` with `strategy: Recreate`) and `ReadWriteOnce` (RWO) block PersistentVolumeClaims (PVCs).** Never use `RollingUpdate` against an RWO PVC (`Multi-Attach` deadlock), and never mount `SqliteCoalescedStore` on **NFS, SMB, EFS (Network File System, Server Message Block, Elastic File System), or `ReadWriteMany` (RWX) volumes** (POSIX advisory locks and WAL shared-memory `-shm` / SHM files can corrupt or split-brain across hosts).
2. **Use `synchronous="FULL"` for power-loss durability.** The default `synchronous="NORMAL"` lowers fsync overhead at the cost of sudden OS power-loss durability.
3. **Never run on ephemeral container root disks.** Losing the PVC resets `epoch_watermarks`, `consumed_jtis`, and unarchived segments.
4. **Set `terminationGracePeriodSeconds` above `store.close(timeout_seconds=10.0)`.** `close()` stops background archive/tailer tasks, checkpoints WAL, closes SQLite, and releases `.kest.lock`.

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: secops-triage
spec:
  serviceName: secops-triage
  replicas: 1
  selector:
    matchLabels:
      app: secops-triage
  template:
    metadata:
      labels:
        app: secops-triage
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: agent
          image: registry.example.com/secops-triage:2.2.0
          env:
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
          volumeMounts:
            - name: kest-ledger
              mountPath: /data
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
            periodSeconds: 10
            failureThreshold: 3
  volumeClaimTemplates:
    - metadata:
        name: kest-ledger
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 5Gi
```

---

## 3. Configuration & Production Wiring

### Constructor Parameters (`SqliteCoalescedStore`)

```python
SqliteCoalescedStore(
    db_path,
    *,
    worker_instance_id: str | None = None,  # defaults to "sqlite-worker"
    session_ttl_seconds: int = 86_400,
    lease_ttl_seconds: int = 30,
    synchronous: Literal["NORMAL", "FULL"] = "NORMAL",
    rotation: RotationConfig | None = None,
    archive_sink: ArchiveSink | None = None,
    segment_signer: SegmentSigner | None = None,
    agent_id: str | None = None,            # defaults to "unknown-agent" until bound
    clock: Callable[[], int] | None = None, # defaults to host int(time.time())
    custom_tombstone_ttl_seconds: int = 604_800,
    max_unpersisted_handoff_heads: int = 10_000,
    max_tombstone_rows: int = 100_000,
    telemetry: KestTelemetry | None = None,
    log_sink: LedgerLogSink | None = None,
    tailer_config: TailerConfig | None = None,
)
```

| Parameter | Default | Production Guidance |
| :--- | :--- | :--- |
| `synchronous` | `"NORMAL"` | Set `"FULL"` on production PVCs where committed ledger entries and epoch watermarks must survive host power loss. |
| `worker_instance_id` | `None` (`"sqlite-worker"`) | Pass pod/host name (e.g., `os.environ.get("POD_NAME")`). Explicit constructor values are never overwritten by `KestRuntime.from_bundle(...)`. |
| `session_ttl_seconds` / `lease_ttl_seconds` | `86_400` / `30` | Must be positive integers (rejects `bool` and `<= 0`). |
| `custom_tombstone_ttl_seconds` | `604_800` | Tombstone retention for custom (non-`sess-<ts>-<hex>`) session IDs. |
| `max_unpersisted_handoff_heads` / `max_tombstone_rows` | `10_000` / `100_000` | Hard table bounds protecting local disk from unauthenticated `HandoffIn` floods or custom-ID churn. Exceeding `max_unpersisted_handoff_heads` raises `SESSION_LOCKED`; exceeding `max_tombstone_rows` raises `LEDGER_WRITE_FAILED`. |
| `rotation` / `archive_sink` / `segment_signer` | `None` | Enable `RotationConfig` + `ArchiveSink` for bounded local PVC usage; `KestRuntime.from_bundle(...)` auto-wires `segment_signer` when `bind_store_identity=True`. |
| `log_sink` / `tailer_config` | `None` | Attach `OtlpHttpJsonLogSink` or `OtelLogExporterSink` for async second-level OpenTelemetry Protocol (OTLP) Security Information and Event Management (SIEM) streaming. |
| `telemetry` | `None` | Pass `KestTelemetry()` directly to `SqliteCoalescedStore`; `KestRuntime.__init__` does not overwrite store telemetry. |

### `RotationConfig` & `ArchiveSink` Walkthrough

`kest-runtime` ships **zero cloud storage SDKs** (`boto3`, GCS, Azure). Supply a thin, **idempotent** `ArchiveSink` keyed by `(artifact.archive_name, artifact.sha256)`. Sealed segments are unlinked **only** after `archive_segment(artifact)` returns `True`.

```python
import os
# Note: `from kest_runtime import ...` works identically for standalone `kest-runtime`.
from kest import (
    CoalescedCommitCoordinator,
    KestRuntime,
    RotationConfig,
    SegmentArtifact,
    SqliteCoalescedStore,
)


class ObjectStoreArchiveSink:
    """Keep outside agent tool packages scanned by `kest audit static` (TID251)."""

    async def archive_segment(self, artifact: SegmentArtifact) -> bool:
        # Upload artifact.local_path to immutable storage (e.g., S3 Object Lock / GCS Bucket Lock)
        # under key artifact.archive_name:
        #   <safe_agent>/<safe_store>/<safe_store>-gen-<NNNNNN>-<ts>-<sha8>.db
        # where <ts> is min_created_at_utc when non-None, else sealed_at_utc.
        # Must be idempotent across retries after a crash between upload and local unlink.
        ...
        return True


store = SqliteCoalescedStore(
    "/data/kest.db",
    synchronous="FULL",
    worker_instance_id=os.environ.get("POD_NAME", "secops-triage-0"),
    rotation=RotationConfig(
        segment_max_bytes=64 * 1024 * 1024,      # 64 MiB net growth per generation
        segment_max_entries=100_000,
        segment_max_age_seconds=3_600,           # 1 hour
        soft_max_disk_bytes=768 * 1024 * 1024,   # 768 MiB warning threshold
        max_disk_bytes=1_024 * 1024 * 1024,      # 1 GiB hard ceiling (blocks new calls)
        drain_headroom_bytes=16 * 1024 * 1024,   # 16 MiB reserved to drain in-flight calls
        disk_check_interval_commits=32,          # optional default
        archive_retry_base_seconds=1.0,          # optional default (<= max)
        archive_retry_max_seconds=60.0,          # optional default
        store_id=None,                           # optional override matching [A-Za-z0-9._-]{1,64}
    ),
    archive_sink=ObjectStoreArchiveSink(),
)
await store.initialize()

runtime = KestRuntime.from_bundle(
    trust_bundle_json,
    manifest_jws,
    policy_jws,
    agent_id="secops-triage",
    workload_signer=workload_signer,
    ledger_signer=ledger_signer,
    coordinator=CoalescedCommitCoordinator(store),
)
```

> **`RotationConfig` invariants:** Construction raises `ValueError` unless `2 * segment_max_bytes <= soft_max_disk_bytes < max_disk_bytes` and `archive_retry_base_seconds <= archive_retry_max_seconds`. All numeric bounds must be positive (non-`bool`).

`KestRuntime.from_bundle(...)` defaults to `bind_store_identity=True`, calling `store.configure_identity(...)` and `store.set_segment_signer(make_segment_signer(ledger_signer))`. In-process child subagent `KestRuntime` instances sharing a parent's `SqliteCoalescedStore` must pass `bind_store_identity=False` (see [Enterprise Research Agent (E2E)](/examples/research-agent/)).

> **External shipper / sidecar pattern (`archive_sink=None`):** Omit `archive_sink` when a sidecar uploads sealed `gen-*.db` files, then call `await store.acknowledge_archived(generation, expected_sha256)`. It refuses active/unsealed generations, validates `expected_sha256` as a 64-character hex SHA-256 digest (`ValueError` otherwise), requires the segment to already be in `"sealed_ro"` state (not `"seal_pending"`), drains active readers, and unlinks the sealed file.

> **`kest audit static` (`TID251`) note:** Keep cloud storage uploader modules outside the package passed to `kest audit static --target`. Custom `ArchiveSink.archive_segment()` coroutines run outside `internal_io_scope()`.

---

## 4. Health Probes (`/livez` vs. `/readyz`), Shutdown & Observability

Keep `/livez` free of storage checks. Wire `/readyz` to **both** `await store.check_readiness()` (side-effect-free: returns `False` without creating files, locking, or running DDL before `initialize()`, while closing/closed, or while a cutover is pending) and `store.health_status()["pressure_state"] != "hard_blocked"`:

```python
from fastapi import FastAPI, Response

app = FastAPI()


@app.get("/livez")
def livez() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz(response: Response) -> dict[str, object]:
    ready = await store.check_readiness()
    status = store.health_status()
    if not ready or status["pressure_state"] == "hard_blocked":
        response.status_code = 503
    return {"ready": ready, **status}
```

### `health_status()` Keys (14 Keys)

`store.health_status()` is synchronous and non-blocking (reads a cached atomic snapshot):

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `pressure_state` | `"ok" \| "soft_warn" \| "hard_blocked"` | Disk pressure tier (`ok`: `< soft_max_disk_bytes`; `soft_warn`: `>= soft_max_disk_bytes`; `hard_blocked`: `>= max_disk_bytes` or filesystem `free < drain_headroom_bytes`). |
| `disk_bytes` | `int` | Current ledger bytes inside `<db_path>.segments/` (or `db_path` + sidecars when `rotation=None`). |
| `superseded_db_bytes` | `int` | Size of an untouched pre-upgrade `db_path` rollback backup (`0` when absent or `rotation=None`). |
| `soft_max_disk_bytes` | `int \| None` | Configured soft warning threshold (`None` when `rotation=None`). |
| `max_disk_bytes` | `int \| None` | Configured hard ceiling (`None` when `rotation=None`). |
| `active_generation` | `int` | Current active generation number (`1` when `rotation=None`). |
| `unarchived_segments` | `int` | Count of sealed `gen-*.db` files still on local disk awaiting archival. |
| `oldest_unarchived_age_seconds` | `float` | Seconds since `sealed_at_utc` of the oldest unarchived local segment (`0.0` when none). |
| `last_archive_error` | `str \| None` | Most recent archival worker error, cleared on success. |
| `last_rotation_error` | `str \| None` | Most recent rotation error, cleared on next successful rotation/cutover. |
| `rotation_deferred_reason` | `str \| None` | Non-null (`"segment_signer_unset"` or `"agent_id_unset"`) if auto-rotation is waiting for runtime wiring. |
| `tailer_lag_entries` | `int` | O(1) estimated unexported ledger rows between `tailer_cursor` and active head (`0` when `log_sink=None`). |
| `tailer_last_error` | `str \| None` | Scrubbed most recent SIEM export error (`None` when healthy or `log_sink=None`). |
| `tailer_skipped_segments` | `int` | Cumulative sealed generations unlinked before `LedgerTailer` drained them (`0` when `log_sink=None`). |

- **Disk pressure behavior:** At `soft_warn`, traffic continues—alert on `last_archive_error` and `oldest_unarchived_age_seconds`. At `hard_blocked`, new reservations, `HandoffOut`, `HandoffIn`, and `append_entry` fail closed with `LEDGER_WRITE_FAILED`, while already-issued in-flight calls (`commit_post_response`, `ResultReturn`, `INDETERMINATE` recovery) drain within `drain_headroom_bytes`. Once `total_bytes >= max_disk_bytes + drain_headroom_bytes`, `commit_post_response` and `ResultReturn` drains also fail closed with `LEDGER_WRITE_FAILED`, and pre-rejection `INDETERMINATE` recovery still rejects the triggering new call. Zero unarchived segments are deleted.
- **Shutdown:** Call `await store.close(timeout_seconds=10.0)` in a `finally` / lifespan block to drain `ArchiveWorker` / `LedgerTailer`, checkpoint WAL, close SQLite, close any owned HTTP client, and release `.kest.lock`.
- **OpenTelemetry metrics** (pass the same `KestTelemetry()` instance to both `SqliteCoalescedStore` and `KestRuntime.from_bundle(...)`; `CoalescedCommitCoordinator` emits the `kest.store_backend="sqlite"` span attribute and `kest_lease_reclaimed_late_arrivals_total` via runtime telemetry):
  - **Rotation & archival:** `kest_ledger_disk_bytes`, `kest_ledger_disk_pressure_state` (`0`/`1`/`2`), `kest_ledger_unarchived_segments`, `kest_ledger_oldest_unarchived_age_seconds`, `kest_ledger_rotations_total`, `kest_ledger_archive_attempts_total{outcome}`, `kest_ledger_archive_duration_ms{outcome}`.
  - **SIEM tailer:** `kest_otlp_tailer_lag_entries`, `kest_otlp_tailer_errors_total`, `kest_otlp_tailer_skipped_segments_total`.
  - **Lease recovery (runtime telemetry):** `kest_lease_reclaimed_late_arrivals_total{store="sqlite"}` (does not increment `kest_store_errors_total`).

---

## 5. Maintenance: Pruning, Backups, Archival & SIEM

### Hot-State Pruning (`lazy_prune` + `prune_expired`)

SQLite automatically calls `lazy_prune()` inside `commit_precall_reservation`, `commit_handoff_or_return`, and generation rotation. For idle or maintenance windows, you can also run bounded batches explicitly (matching PostgreSQL's API):

```python
while True:
    res = await store.prune_expired(batch_size=500)
    if not res.has_more:
        break
```

Expired `session_state` rows with no unresolved `inflight_intents` move into `session_tombstones` using tiered TTLs (`2 * session_ttl_seconds` for generated IDs; `custom_tombstone_ttl_seconds` for custom IDs) and advance `epoch_watermarks.max_pruned_created_utc` only when `parsed_created_utc <= now_utc`.

### Online Live-State Backup & Cold-PVC Restore

Sealed segments archive history, while mutable state (`session_state`, `epoch_watermarks`, `consumed_jtis`, `session_tombstones`, `tailer_cursor`) lives in the active generation. Run `backup_live_state()` on a schedule:

```python
summary = await store.backup_live_state("/backups/kest-live-backup.db", pages_per_step=128)
# Keys: sha256, generation, store_id, size_bytes, active_sessions,
#       max_bundle_epoch, max_revocation_epoch
```

`backup_live_state()` uses SQLite's online `Connection.backup()` API on a read-only handle (yielding every `pages_per_step=128` pages), converts the copy to `DELETE` mode, fsyncs, atomically replaces `dest_path`, and—when rotation is enabled—writes `<dest_path>.current.json`:

```json
{
  "schema_version": "1.0",
  "active_generation": 12,
  "active_file": "gen-000012.db",
  "store_id": "store-0123456789abcdef",
  "sha256": "e3b0c442..."
}
```

To restore onto an empty replacement PVC before starting the pod:

```bash
export BACKUP_DB="/restore/kest-live-backup.db"
export SEGMENTS_DIR="/data/kest.db.segments"

# 1. Verify SHA-256 against companion .current.json
python3 - <<'PY'
import hashlib, json, os, pathlib, sys
backup_db = pathlib.Path(os.environ["BACKUP_DB"])
meta = json.loads(pathlib.Path(f"{backup_db}.current.json").read_text())
actual = hashlib.sha256(backup_db.read_bytes()).hexdigest()
if actual != meta["sha256"]:
    sys.exit(f"checksum mismatch: expected {meta['sha256']}, got {actual}")
print(f"verified {meta['active_file']} (store_id={meta['store_id']})")
PY

# 2. Seed <db_path>.segments/<active_file> and CURRENT
mkdir -p "${SEGMENTS_DIR}"
ACTIVE_FILE=$(python3 -c 'import json, os; print(json.load(open(os.environ["BACKUP_DB"] + ".current.json"))["active_file"])')
cp "${BACKUP_DB}" "${SEGMENTS_DIR}/${ACTIVE_FILE}"
python3 - <<'PY'
import json, os, pathlib
backup_db = os.environ["BACKUP_DB"]
segments_dir = pathlib.Path(os.environ["SEGMENTS_DIR"])
meta = json.loads(pathlib.Path(f"{backup_db}.current.json").read_text())
current = {
    "schema_version": meta["schema_version"],
    "active_generation": meta["active_generation"],
    "active_file": meta["active_file"],
    "store_id": meta["store_id"],
}
(segments_dir / "CURRENT").write_text(json.dumps(current))
PY
```

On startup, `initialize()` reloads `store_id` and `active_generation`, runs `PRAGMA quick_check(1)`, and clamps `tailer_cursor` if it points ahead of the restored generation.

### Phase B: Async Second-Level SIEM Tailing

Attach a `LedgerLogSink` (and optional `TailerConfig`) to stream signed, payload-free decisions within seconds without blocking commits:

- **`OtlpHttpJsonLogSink` (zero extra deps):** Reuses `httpx`, auto-appends `/v1/logs` if missing, permits cleartext `http://` on loopback (`localhost`, `127.0.0.1`, `::1`) without `allow_insecure_http=True`, requires `https://` for non-loopback endpoints (unless `allow_insecure_http=True`), sets `follow_redirects=False`, caps responses at `1 MiB`, and advances `tailer_cursor` only on HTTP `2xx` with empty body or valid JSON where `partialSuccess.rejectedLogRecords` is absent, `null`, non-`bool` integer `0`, or `"0"`.
- **`OtelLogExporterSink` (existing OTel SDK exporters):** Wraps any `LogExporter`-compatible exporter (e.g., gRPC `OTLPLogExporter`), running `exporter.export(batch)` in `asyncio.to_thread(...)` outside `internal_io_scope()`.

```python
import os
# Note: `from kest_runtime import ...` works identically for standalone `kest-runtime`.
from kest import OtlpHttpJsonLogSink, SqliteCoalescedStore, TailerConfig

siem_sink = OtlpHttpJsonLogSink(
    "https://otel-collector.monitoring.svc.cluster.local:4318",
    headers={"Authorization": f"Bearer {os.environ['OTEL_COLLECTOR_TOKEN']}"},
    timeout_seconds=5.0,
)

store = SqliteCoalescedStore(
    "/data/kest.db",
    synchronous="FULL",
    rotation=rotation_cfg,
    archive_sink=archive_sink,
    log_sink=siem_sink,
    tailer_config=TailerConfig(
        batch_size=100,
        poll_interval_seconds=0.5,
        cursor_flush_interval_seconds=1.0,
    ),
)
```

`LedgerTailer` closes its short-lived read-only SQLite handle before every `export_batch()` call so collector outages never pin WAL checkpoints. `ArchiveWorker` never waits on `tailer_cursor` before unlinking archived segments; deduplicate downstream on `kest.entry_id`. `log_sink` also works when `rotation=None`.

---

## 6. Verification & Forensics (`kest verify` & `kest explain`)

`kest verify` and `kest explain` accept single `.db` files, repeatable `--ledger` flags, flat `<db_path>.segments/` directories, and nested archive trees `<archive_root>/<safe_agent>/<safe_store>/`.

```bash
# Verify a full archived stream (gen-000001 through latest)
kest verify \
  --ledger ./archive/secops-triage/store-0123456789abcdef \
  --trust-bundle ./trust_bundle.json \
  --json

# Verify a live PVC whose earlier generations were already archived and unlinked
kest verify \
  --ledger /data/kest.db.segments \
  --trust-bundle ./trust_bundle.json \
  --allow-archived-prefix \
  --json

# Cross-service witness verification (SQLite or PostgreSQL peer)
kest verify \
  --ledger ./archive/secops-triage/store-triage \
  --witness-ledger ./archive/secops-deployer/store-deployer \
  --trust-bundle ./trust_bundle.json \
  --json

# Explain a session spanning multiple generations
kest explain \
  --ledger ./archive/secops-triage/store-0123456789abcdef \
  --session-id sess-1797656920-a1b2c3... \
  --trust-bundle ./trust_bundle.json \
  --json
```

- Without `--allow-archived-prefix`, `kest verify` requires `generation == 1`, detecting whole-prefix deletion.
- With `--allow-archived-prefix`, rotated streams starting at `first_generation > 1` may start sessions at `base_seq > 0` with contiguous sequence numbers and valid parent hashes.
- Inspect `segments_verified`, `segment_chain_verified` (`true` / `false` / `null`), `archived_prefix_sessions`, and `completeness_scope` (`"intra_session_only"` on SQLite primary ledgers). For PostgreSQL peers, pass `--witness-pg-dsn-env <ENV>` or `--witness-jsonl <path>`.

---

## 7. Common Pitfalls & Related References

- **Mounting SQLite on NFS/EFS/`ReadWriteMany`:** Advisory locks and `-shm` files can corrupt or split-brain across hosts. Use a `ReadWriteOnce` block PVC with `replicas: 1`, or move to [`PostgresCoalescedStore`](/guides/postgres-deployments/).
- **Wiring `pressure_state == "hard_blocked"` to `/livez`:** Restarting the pod does not free unarchived segments and causes a crash loop. Always wire probes to `/readyz`.
- **Leaving `synchronous="NORMAL"` on production PVCs:** Set `synchronous="FULL"` for sudden OS power-loss durability.
- **Sharing one `SqliteCoalescedStore` across distinct `agent_id`s:** `configure_identity()` rejects a second `agent_id` with `ValueError`. In-process child subagent runtimes sharing the parent's store must pass `bind_store_identity=False`.
- **Skipping `await store.close()` before offline inspection:** Uncheckpointed WAL pages can leave `kest.db` incomplete during verification or backup.

### Related References

- [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/) — Decision flowchart, shared guarantees, and SQLite → PostgreSQL migration path.
- [PostgreSQL Stateless Deployments](/guides/postgres-deployments/) — Tier 2 multi-replica stateless `Deployment`s, Cloud Run, ECS, and shared MCP servers.
- [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) — Zero-downtime bundle rotation and emergency key revocation.
- [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) — Pre-merge CI gates and full cross-mode verification workflows.
- [Python SDK (`kest_runtime`)](/reference/python-sdk/) · [`kest` CLI Reference](/reference/cli/)
- [SQLite Ledger Lifecycle & SIEM Example](/examples/sqlite-ledger-lifecycle/) — Offline runnable end-to-end example.
- [Enterprise Research Agent (E2E)](/examples/research-agent/) · [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) — Full SQLite WAL multi-agent applications (including `bind_store_identity=False` for in-process subagents and `--witness-ledger` verification).
