---
title: Python SDK (kest_runtime)
description: Complete API reference for KestRuntime, BundleRing, KestSession, stores, permits, and errors.
---

The `kest-runtime` package is a pure backend Python SDK (`>=3.11,<3.16`) with zero CLI or development dependencies.

> **Installation:** Install via the top-level meta-package (`pip install kest` or `"kest[fastapi,mcp,langgraph]"`) or directly via `pip install kest-runtime`. All top-level symbols below export identically from both `from kest import ...` and `from kest_runtime import ...`, while framework adapters import from `kest_runtime.adapters.*`.

## Package Exports (`kest_runtime`)

```python
from kest_runtime import (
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
    LedgerRecord,
    LedgerSignInput,
    LineageStore,
    LocalKeyPopVerifier,
    PermitState,
    ResponseGateResult,
    SessionSnapshotData,
    SessionStateStore,
    SignerConfig,
    SqliteCoalescedStore,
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
) -> KestRuntime
```

Verifies `manifest_jws` and `policy_jws` against `trust_bundle_json`, checks `agent_id` charter existence via `CompiledBundle.charter_effective_limits_json(agent_id)`, and raises `KestDeniedError` fail-closed on invalid signatures, expired bundles, or epoch rollback (`BUNDLE_ROLLBACK_DETECTED`).

### `reload_bundle(manifest_jws, policy_jws)`

Atomically compiles a newer bundle and rotates `self.ring` without dropping active sessions (`self.ring.rotate(...)`). Rejects stale `bundle_epoch` or `revocation_epoch` rollbacks.

### `new_session(session_id: str | None = None) -> KestSession`

Creates a fresh `KestSession` (defaulting `scope_id="root"`, or generating `sess-<hex>`).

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

### `freeze_initial_tools(session, tools)`

Snapshots and pins tool schemas registered on a `KestSession` intersecting with `agent_allowed_tools[self.agent_id]`.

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
- `await permit.inspect_response(response_bytes: bytes) -> ResponseGateResult`: commits response taints, response size checks (`RESPONSE_SIZE_EXCEEDED`), and two-phase COI zone scans (`POST_RESPONSE_ZONE_VIOLATION`, `UNTAGGED_MULTITENANT_RESPONSE`) directly to the ledger.
- `permit.retire()`: marks permit retired on block exit (`PermitState.ISSUED` / `PermitState.DISPATCHING` -> `PermitState.RETIRED`).

---

## `BundleRing`

Two-slot immutable `CompiledBundle` manager supporting zero-downtime epoch rotation:
- `rotate(new_bundle, new_meta)`: rejects rollback; preserves `previous` only if `revocation_epoch` has not incremented.
- `select_for_digest(manifest_digest)`: selects matching `current` or grace-window `previous` bundle.

---

## `SqliteCoalescedStore` & `InMemoryCoalescedStore`

- `SqliteCoalescedStore(db_path: str | Path, *, worker_instance_id: str = "sqlite-worker", session_ttl_seconds: int = 86_400, lease_ttl_seconds: int = 30, synchronous: Literal["NORMAL", "FULL"] = "NORMAL")`: production SQLite WAL store enforcing durable coalesced writes (`await store.initialize()`).
- `InMemoryCoalescedStore(*, worker_instance_id: str = "mem-worker", session_ttl_seconds: int = 86_400, lease_ttl_seconds: int = 30)`: deterministic test store implementing `SessionStateStore` and `LineageStore`.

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
