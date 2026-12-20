---
title: SQLite Ledger Operations, Rotation & SIEM Export
description: Run SqliteCoalescedStore on long-lived ReadWriteOnce PVCs with Whole-DB Generation Rotation, verified archival, online backups, /readyz probes, multi-segment verification, and async OTLP SIEM tailing.
---

By default, `SqliteCoalescedStore("/data/kest.db")` writes to a single SQLite WAL file. For long-running single-host agent pods backed by a PersistentVolumeClaim (PVC), enable **Whole-DB Generation Rotation** (`RotationConfig`), **verified archival** (`ArchiveSink`), **online live-state backups** (`backup_live_state()`), and optional **async SIEM tailing** (`LedgerLogSink`).

## When to Use SQLite vs. PostgreSQL

| Topology | Recommended Backend | Why |
| :--- | :--- | :--- |
| Local dev, demos, CLI/desktop/edge agents, single-VM daemons, isolated `replicas: 1` pod-pinned workers | **Tier 1: `SqliteCoalescedStore`** *(this guide)* | Zero external database required; single-writer local WAL file with optional generation rotation, archival, and SIEM tailing. |
| Multi-replica Kubernetes `Deployment`s, HPA autoscaling, Cloud Run, ECS, shared MCP servers | **Tier 2: [`PostgresCoalescedStore`](/guides/postgres-deployments/)** | `StatefulSet` + `ReadWriteOnce` PVCs block horizontal scaling and cannot share taints, Chinese Wall locks, `consumed_jtis`, or `epoch_watermarks` across replicas. |

---

## 1. Storage & Kubernetes Deployment Requirements

`SqliteCoalescedStore` is a **single-writer local-disk store**. Production pods must satisfy four infrastructure rules:

1. **Use `StatefulSet` (or `Deployment` with `strategy: Recreate`) and `ReadWriteOnce` block PVCs.** Never run a `RollingUpdate` deployment against a `ReadWriteOnce` PVC (`Multi-Attach` rollout deadlock), and never mount `SqliteCoalescedStore` on network/shared filesystems (**NFS, SMB, EFS, or `ReadWriteMany` volumes are unsupported** because POSIX advisory locks and SQLite WAL `-shm` files can corrupt or split-brain across hosts).
2. **Use `synchronous="FULL"` for power-loss durability.** The default `synchronous="NORMAL"` trades crash-after-OS-power-loss durability for lower fsync overhead; set `synchronous="FULL"` on production PVCs where committed ledger entries and epoch watermarks must survive sudden host power loss.
3. **Never run on ephemeral container root disks.** Losing the PVC resets `epoch_watermarks`, `consumed_jtis`, and unarchived ledger segments.
4. **Set `terminationGracePeriodSeconds` above `store.close(timeout_seconds=10.0)`.** On `SIGTERM`, `await store.close(timeout_seconds=10.0)` stops and drains the background archive and SIEM tailer tasks, checkpoints the active WAL, and releases `.kest.lock` (never unlinking `.kest.lock` on POSIX). Set Kubernetes `terminationGracePeriodSeconds: 30` (or higher).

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
          image: registry.example.com/secops-triage:2.1.0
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

When rotation is enabled with `db_path="/data/kest.db"`, Kest manages a sibling directory `/data/kest.db.segments/` containing:

- `.kest.lock` — Exclusive OS advisory lock acquired on `initialize()` (`SESSION_STORE_UNAVAILABLE` if another process holds the directory).
- `CURRENT` — Atomically replaced JSON pointer (`schema_version`, `active_generation`, `active_file`, `store_id`).
- `gen-NNNNNN.db` — Only the active generation uses `WAL` mode; every sealed older generation is checkpointed (`wal_checkpoint(TRUNCATE)`), switched to `journal_mode = DELETE`, and signed with `JWS_TYP_SEGMENT_META` (`application/kest-segment-meta+jws`).

> **Upgrading from an existing single-file `kest.db`:** On first startup with `RotationConfig`, Kest copies the pre-existing `kest.db` via SQLite's online backup API into `<db_path>.segments/gen-000001.db` without mutating the original `kest.db`. The untouched rollback file is excluded from the rotation-blocking quota and reported separately in `health_status()["superseded_db_bytes"]`; remove it after verifying the upgrade.

---

## 2. Configure `RotationConfig` & `ArchiveSink`

`kest-runtime` ships **zero cloud storage SDKs** (`boto3`, GCS, Azure). Supply a thin, **idempotent** `ArchiveSink` keyed by `(artifact.archive_name, artifact.sha256)`. Sealed segments are unlinked from the PVC **only** after `archive_segment(artifact)` returns `True`.

```python
import os
from kest_runtime import (
    ArchiveSink,
    CoalescedCommitCoordinator,
    KestRuntime,
    RotationConfig,
    SegmentArtifact,
    SqliteCoalescedStore,
)


class ObjectStoreArchiveSink:
    """Example caller-supplied ArchiveSink (keep outside agent tool packages scanned by kest audit static)."""

    async def archive_segment(self, artifact: SegmentArtifact) -> bool:
        # Upload artifact.local_path to immutable object storage (e.g., S3 Object Lock / GCS Bucket Lock)
        # under key artifact.archive_name (<safe_agent>/<safe_store>/<safe_store>-gen-<NNNNNN>-<ts>-<sha8>.db).
        # Must be idempotent if retried after a crash between remote upload and local unlink.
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
    ),
    archive_sink=ObjectStoreArchiveSink(),
)
await store.initialize()

coordinator = CoalescedCommitCoordinator(store)
runtime = KestRuntime.from_bundle(
    trust_bundle_json,
    manifest_jws,
    policy_jws,
    agent_id="secops-triage",
    workload_signer=workload_signer,
    ledger_signer=ledger_signer,
    coordinator=coordinator,
)
```

`KestRuntime.from_bundle(...)` defaults to `bind_store_identity=True`, automatically calling `store.configure_identity(agent_id=..., worker_instance_id=..., clock=clock)` (forwarding raw `clock`, which is `None` when omitted so the store keeps its own default clock) and `store.set_segment_signer(make_segment_signer(ledger_signer))` when the store supports them. An explicitly passed `worker_instance_id` or `clock` on `SqliteCoalescedStore` always takes precedence over `KestRuntime`. In-process child subagent `KestRuntime` instances sharing a parent's `SqliteCoalescedStore` must pass `bind_store_identity=False` (see [Enterprise Research Agent (E2E)](/examples/research-agent/)).

> **External shipper / sidecar pattern (`archive_sink=None`):** If you upload sealed `gen-*.db` files from a separate process or sidecar, omit `archive_sink` and call `await store.acknowledge_archived(generation, expected_sha256)` after remote durability is confirmed. `acknowledge_archived` refuses active or unsealed generations, verifies the SHA-256 digest, drains active readers, and unlinks the sealed file.

> **`kest audit static` (`TID251`) note:** Keep cloud storage uploader modules outside the agent tool package passed to `kest audit static --target`, because raw HTTP/cloud SDK imports inside scanned agent code are intentionally flagged by `TID251`. Custom `ArchiveSink.archive_segment()` coroutines execute outside `internal_io_scope()`.

---

## 3. Wire `/readyz` Probes & Monitoring (`health_status()`)

`store.health_status()` is synchronous and non-blocking (reads a cached atomic snapshot). Wire it to Kubernetes **`/readyz` (readiness)** — **never** to `/livez` (liveness), because killing a pod under `hard_blocked` disk pressure causes a crash loop without freeing unarchived segments.

```python
from fastapi import FastAPI, Response

app = FastAPI()


@app.get("/readyz")
def readyz(response: Response) -> dict[str, object]:
    status = store.health_status()
    if status["pressure_state"] == "hard_blocked":
        response.status_code = 503
    return status
```

`store.health_status()` always returns all **14 keys**:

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

### Disk Pressure Behavior & OpenTelemetry Metrics

- At `soft_warn`, traffic continues normally; alert operators to inspect `last_archive_error` and `oldest_unarchived_age_seconds`.
- At `hard_blocked`, new tool reservations (`commit_precall_reservation`), `HandoffOut`, `HandoffIn`, and direct `append_entry` fail closed with `KestDeniedError(DenialCode.LEDGER_WRITE_FAILED)`. Already-issued in-flight calls (`commit_post_response`, `ResultReturn`, and `INDETERMINATE` expired-lease recovery) continue draining inside `drain_headroom_bytes`, and zero unarchived segments are ever deleted.
- Pass `telemetry=KestTelemetry()` to `SqliteCoalescedStore` to emit bounded-cardinality OTel metrics (zero `session_id`/`entry_id`/`segment_id` labels) plus the `kest.store_backend="sqlite"` span attribute:
  - **Phase A:** `kest_ledger_disk_bytes`, `kest_ledger_disk_pressure_state` (`0`/`1`/`2`), `kest_ledger_unarchived_segments`, `kest_ledger_oldest_unarchived_age_seconds`, `kest_ledger_rotations_total`, `kest_ledger_archive_attempts_total{outcome}`, `kest_ledger_archive_duration_ms{outcome}`.
  - **Phase B:** `kest_otlp_tailer_lag_entries`, `kest_otlp_tailer_errors_total`, `kest_otlp_tailer_skipped_segments_total`.
  - **Lease recovery:** `kest_lease_reclaimed_late_arrivals_total{store="sqlite"}` (does not increment `kest_store_errors_total`).

---

## 4. Online Live-State Backup & Cold-PVC Restore

Sealed archived segments preserve historical audit entries, while live mutable state (`session_state`, `epoch_watermarks`, `consumed_jtis`, `session_tombstones`, `tailer_cursor`) resides in the active generation. Run `backup_live_state()` on a periodic operator schedule to protect anti-rollback watermarks and active sessions against total PVC loss:

```python
summary = await store.backup_live_state(
    "/backups/kest-live-backup.db",
    pages_per_step=128,
)
# summary keys:
# {
#   "sha256": "...",
#   "generation": 12,
#   "store_id": "store-0123456789abcdef",
#   "size_bytes": 262144,
#   "active_sessions": 14,
#   "max_bundle_epoch": 3,
#   "max_revocation_epoch": 2,
# }
```

`backup_live_state()` uses SQLite's online `Connection.backup()` API on a dedicated read-only handle (yielding every `pages_per_step=128` pages so authorizations proceed concurrently), converts the backup to `DELETE` mode, fsyncs, atomically replaces `dest_path`, and — when rotation is enabled — atomically writes a companion `<dest_path>.current.json`:

```json
{
  "schema_version": "1.0",
  "active_generation": 12,
  "active_file": "gen-000012.db",
  "store_id": "store-0123456789abcdef",
  "sha256": "e3b0c442..."
}
```

### Cold-PVC Restore Procedure

Before starting the pod against a replacement empty PVC, run a restore init step that verifies the backup checksum against `.current.json`:

```bash
BACKUP_DB="/restore/kest-live-backup.db"
BACKUP_META="/restore/kest-live-backup.db.current.json"
SEGMENTS_DIR="/data/kest.db.segments"

# 1. Verify SHA-256 of the backup DB against the companion .current.json
python3 - <<'PY'
import hashlib, json, pathlib, sys
meta = json.loads(pathlib.Path("/restore/kest-live-backup.db.current.json").read_text())
actual = hashlib.sha256(pathlib.Path("/restore/kest-live-backup.db").read_bytes()).hexdigest()
if actual != meta["sha256"]:
    sys.exit(f"checksum mismatch: expected {meta['sha256']}, got {actual}")
print(f"verified {meta['active_file']} (store_id={meta['store_id']})")
PY

# 2. Seed <db_path>.segments/<active_file> and CURRENT
mkdir -p "${SEGMENTS_DIR}"
ACTIVE_FILE=$(python3 -c 'import json; print(json.load(open("/restore/kest-live-backup.db.current.json"))["active_file"])')
cp "${BACKUP_DB}" "${SEGMENTS_DIR}/${ACTIVE_FILE}"
python3 - <<'PY'
import json, pathlib
meta = json.loads(pathlib.Path("/restore/kest-live-backup.db.current.json").read_text())
current = {
    "schema_version": meta["schema_version"],
    "active_generation": meta["active_generation"],
    "active_file": meta["active_file"],
    "store_id": meta["store_id"],
}
pathlib.Path("/data/kest.db.segments/CURRENT").write_text(json.dumps(current))
PY
```

On startup, `SqliteCoalescedStore.initialize()` reloads `store_id` and `active_generation` from `CURRENT`, runs `PRAGMA quick_check(1)`, and clamps `tailer_cursor` to `(active_generation, 0)` with a warning if the persisted cursor generation exceeds the restored generation.

---

## 5. Multi-Segment Offline Verification & Forensics

`kest verify` and `kest explain` accept single `.db` files, repeatable `--ledger` flags, flat `<db_path>.segments/` directories, and nested archive trees `<archive_root>/<safe_agent>/<safe_store>/`.

```bash
# Verify a full archived stream (gen-000001 through latest; detects deleted/reordered segments)
kest verify \
  --ledger ./archive/secops-triage/store-0123456789abcdef \
  --trust-bundle ./trust_bundle.json \
  --json

# Verify a live PVC directory whose earlier generations were already archived and unlinked
kest verify \
  --ledger /data/kest.db.segments \
  --trust-bundle ./trust_bundle.json \
  --allow-archived-prefix \
  --json

# Cross-service witness verification across rotated peer archives (grouped globally by store_id)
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

Key verification rules:

- Without `--allow-archived-prefix`, `kest verify` requires the stream to start at `generation == 1`, catching whole-prefix deletion of `gen-000001.db`.
- Passing `--allow-archived-prefix` permits sessions in a rotated stream (`first_generation > 1`) to start at `base_seq > 0` with contiguous sequence numbers and valid parent hashes. It never weakens verification for unrotated single-file ledgers or generation-1 streams.
- Check `segments_verified`, `segment_chain_verified` (`true` / `false` / `null`), `archived_prefix_sessions`, and `completeness_scope` (`"intra_session_only"` on SQLite primary ledgers) in `kest verify --json`, and `causal_summary.session_state_complete` in `kest explain --json`. When a single-host SQLite agent delegates to a PostgreSQL-backed peer service, pass `--witness-pg-dsn-env <ENV>` (with optional `--witness-schema` / `--witness-agent-id`) or `--witness-jsonl <path>` for cross-mode witness verification.

---

## 6. Phase B: Async Second-Level SIEM Tailing

To stream committed, JWS-signed decisions to a SIEM or OpenTelemetry Collector within seconds **without** blocking SQLite commits or adding a mandatory `opentelemetry-sdk` dependency, attach a `LedgerLogSink` and optional `TailerConfig` to `SqliteCoalescedStore`:

### Option A: Built-in `OtlpHttpJsonLogSink` (Zero Extra Dependencies)

Reuses `httpx`, enforces `https://` for non-loopback endpoints (unless `allow_insecure_http=True`), sends via `client.stream("POST", ...)` with `follow_redirects=False`, enforces a streaming `1 MiB` response-body cap, and advances `tailer_cursor` only on HTTP `2xx` with empty body or valid JSON where `partialSuccess.rejectedLogRecords` is absent, `null`, non-`bool` integer `0`, or unsigned decimal string `"0"`:

```python
import os

from kest_runtime import OtlpHttpJsonLogSink, SqliteCoalescedStore, TailerConfig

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

### Option B: `OtelLogExporterSink` (Existing OpenTelemetry SDK Exporters)

Wraps any OpenTelemetry `LogExporter`-compatible object (such as `OTLPLogExporter` over gRPC or HTTP), translating records via `opentelemetry.sdk.logs.ReadableLogRecord` (falling back to legacy `opentelemetry.sdk._logs.ReadableLogRecord` or a compatible duck-typed shim), and runs synchronous `exporter.export(batch)` in `asyncio.to_thread(...)` outside `internal_io_scope()`:

```python
from opentelemetry.exporter.otlp.proto.grpc._log_exporter import OTLPLogExporter
from kest_runtime import OtelLogExporterSink, SqliteCoalescedStore

otel_sink = OtelLogExporterSink(OTLPLogExporter(endpoint="http://127.0.0.1:4317"))
store = SqliteCoalescedStore(
    "/data/kest.db",
    rotation=rotation_cfg,
    archive_sink=archive_sink,
    log_sink=otel_sink,
)
```

### SIEM Operational Guarantees

- **Zero raw payloads or secrets:** Exported `LedgerLogRecord` entries contain only signed `jws_compact`, hashes, IDs, closed `event_kind`/`denial_code`, optional OTel `trace_id` (omitted in OTLP/HTTP JSON or set to `0` in `OtelLogExporterSink` when unset or all zeros), and workload identity (`agent_id`, `worker_instance_id`, `store_id`).
- **WAL checkpoint safe:** `LedgerTailer` closes its short-lived read-only SQLite connection before every network `export_batch()` call so collector outages never pin WAL checkpoints.
- **Strictly decoupled from local segment deletion:** `ArchiveWorker` never waits on `tailer_cursor` before unlinking an archived segment. Deduplicate downstream SIEM ingestion by `kest.entry_id` (at-least-once delivery across crashes).
- **Single-file support:** `log_sink` also works when `rotation=None`, tailing `db_path` at `generation = 1`.

---

## Related References

- [PostgreSQL Stateless Deployments](/guides/postgres-deployments/) — Tier 2 multi-replica stateless `Deployment`s, Cloud Run, ECS, and shared MCP servers.
- [Python SDK (`kest_runtime`)](/reference/python-sdk/) — Full constructor signatures for `RotationConfig`, `ArchiveSink`, `TailerConfig`, `OtlpHttpJsonLogSink`, `OtelLogExporterSink`, and `SqliteCoalescedStore`.
- [`kest` CLI Reference](/reference/cli/) — Repeatable `--ledger`, `--witness-ledger`, `--allow-archived-prefix`, JSON schemas, and exit codes.
- [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) — Pre-merge CI gates and offline incident workflows.
- [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) — Zero-downtime bundle rotation and emergency key revocation.
- [SQLite Ledger Lifecycle & SIEM Example](/examples/sqlite-ledger-lifecycle/) — Offline runnable end-to-end example exercising rotation, archival, online backup, health probes, OTLP SIEM tailing, and multi-segment verification.
