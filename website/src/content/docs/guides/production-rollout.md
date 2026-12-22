---
title: Shadow Mode, Rollout & Revocation
description: Roll out new policies safely with time-bounded shadow mode, rotate bundles zero-downtime with BundleRing, block rollbacks, and revoke compromised keys immediately.
---

Flipping a brand-new policy straight to `enforce` on production agents can break unexpected legitimate workflows. Kest gives teams a **time-bounded Shadow Mode**, **zero-downtime `BundleRing` hot-reload**, **monotonic anti-rollback**, and **instant key revocation** — all enforced by the Rust kernel.

## Production Architecture & Lifecycle At a Glance

How the pieces fit together across CI, runtime pods, storage, and forensics:

| Stage | How It Works in Production | Owner / Guide |
| :--- | :--- | :--- |
| **1. Key Custody & Lean Containers** | Sign `manifest.jws` (`manifest_signers`) and `policy.jws` (`policy_signers`) via Key Management Service / Hardware Security Module (KMS/HSM) in release CI; hold `approval_signers` in your out-of-band approval portal. Production images install `kest` (plus `[fastapi,mcp,langgraph,postgres]` as needed — omit `kest-devtools`) and hold only `trust_bundle.json`, `workload_signer`, and `ledger_signer`. | Platform / Security · [Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/) |
| **2. Pre-Merge CI Gates** | Gate every code and policy PR with `kest manifest verify`, `kest policy check`, `kest audit static`, and `kest audit runtime`. | CI Pipeline · [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/) |
| **3. State & Ledger Topology** | Use **Tier 2 `PostgresCoalescedStore`** for stateless multi-replica `Deployment`s, Horizontal Pod Autoscaler (HPA), Cloud Run, ECS, and shared MCP servers (zero runtime data definition language / DDL via `kest db schema`). Use **Tier 1 `SqliteCoalescedStore`** (`synchronous="FULL"`, `RotationConfig`, `ArchiveSink`) only for single-host / `replicas: 1` PersistentVolumeClaim (PVC)-pinned workloads. | SRE / Infra · [Choosing a Store](/guides/choosing-a-store/) · [PostgreSQL](/guides/postgres-deployments/) · [SQLite](/guides/sqlite-ledger-operations/) |
| **4. Health Probes (`/livez` vs `/readyz`)** | Keep `/livez` free of DB checks. Wire `/readyz` to `await store.check_readiness()` (PostgreSQL or SQLite) and also check `store.health_status()["pressure_state"] != "hard_blocked"` on SQLite so transient DB failovers or disk caps shed traffic without restart storms. | SRE / App |
| **5. Rollout, Revocation & Audit Shipping** | Start in Shadow Mode (`shadow_expires_at`), promote via `BundleRing` `bundle_epoch` bumps, revoke via `revocation_epoch`, and ship immutable audit logs via Write-Ahead Log change data capture (WAL CDC) / Lakebase Synced Tables (PostgreSQL) or `LedgerTailer` OpenTelemetry Protocol (OTLP) sinks (SQLite). Verify offline with `kest verify` / `kest explain`. | Security / Oncall · Below & [Auditing](/guides/auditing-and-forensics/) |

## 1. Enable Time-Bounded Shadow Mode

In `manifest.json`, configure the agent charter with `"enforcement_mode": "shadow"` and a mandatory Unix timestamp expiry `"shadow_expires_at"`:

```json
"agents": {
  "research-lead": {
    "enforcement_mode": "shadow",
    "shadow_expires_at": 1800604800,
    "allowed_tools": ["read_client_a_memo", "read_client_b_memo", "read_public_feed"],
    ...
  }
}
```

- **Before `shadow_expires_at`:** Policy/mode-eligible violations (e.g., reading `Client_A` then `Client_B` in the same session) execute as **`ShadowAllow`**, logging `SHADOW_WOULD_DENY` events in the ledger so you can audit impact with `kest explain`. Structural and security invariants—including `BUNDLE_ROLLBACK_DETECTED`, `SESSION_LOCKED`, approval verification/schema/replay failures, `RESPONSE_SIZE_EXCEEDED`, `UNTAGGED_MULTITENANT_RESPONSE`, and `TOOL_UNCLASSIFIED`—still **hard-deny** in shadow mode.
- **After `shadow_expires_at`:** Shadow mode **never stays open forever**. Kest fails closed immediately with `DenialCode.SHADOW_WINDOW_EXPIRED` (even on benign tools like `read_public_feed`). Any session that observed conflicting Conflict of Interest (COI) zones during shadow mode locks **permanently** once `shadow_expires_at` passes—upgrading to `enforce` (`bundle_epoch=2`) does **not** unlock it; open fresh sessions instead.

## 2. Zero-Downtime Upgrade (`reload_bundle`)

When ready to enforce, sign a new manifest + policy bundle with `bundle_epoch` incremented (`1` → `2`) and `"enforcement_mode": "enforce"`, then reload live without restarting the process:

```python
from kest import DenialCode, KestDeniedError

# Assumes an initialized `runtime` instance.
runtime.reload_bundle(m2_jws, p2_jws)
assert runtime.ring.current.bundle_epoch == 2
assert runtime.ring.previous is not None  # grace slot kept for in-flight sessions
```

Inside `runtime.reload_bundle(manifest_jws, policy_jws)`:

1. `CompiledBundle.from_bundles(...)` verifies `EdDSA`/`ES256` signatures and confirms `runtime.agent_id` exists in the new manifest.
2. `BundleRing.rotate(...)` compares epochs against `runtime.ring.current`.
3. Any downgrade in `bundle_epoch` or `revocation_epoch` raises `KestDeniedError(DenialCode.BUNDLE_ROLLBACK_DETECTED)`.
4. Because `revocation_epoch` stayed the same (`1` → `1`), `runtime.ring.previous` retains the prior bundle as a grace slot for already-in-flight sessions.

## 3. Prove Enforcement Cutover

After upgrading to `bundle_epoch=2` (`enforce`), verify that previously shadow-allowed conflicts now hard-deny on **fresh** sessions (sessions that already observed conflicting zones during shadow mode remain permanently locked and cannot be unlocked by upgrading to `enforce`):

```python
from kest import DenialCode, KestDeniedError

enforce_sess = runtime.new_session("sess-enforce-001")
async with runtime.guard(enforce_sess, "read_client_a_memo", {"doc": "a"}):
    pass
try:
    async with runtime.guard(enforce_sess, "read_client_b_memo", {"doc": "b"}):
        raise AssertionError("conflicting COI read must deny in enforce mode")
except KestDeniedError as exc:
    assert exc.code is DenialCode.CHINESE_WALL_CONFLICT
```

## 4. Emergency Key Revocation (`revocation_epoch` Bump)

If a signing key or workload credential is compromised, increment **both** `bundle_epoch` and `revocation_epoch` (e.g., `bundle_epoch=3`, `revocation_epoch=2`):

```python
runtime.reload_bundle(m3_jws, p3_jws)
assert runtime.ring.current.revocation_epoch == 2
assert runtime.ring.previous is None  # grace slot cleared IMMEDIATELY
```

Clearing `runtime.ring.previous` guarantees no in-flight session can continue authenticating against revoked credentials.

## Stateless Multi-Replica Rollouts (`PostgresCoalescedStore`)

When deploying horizontally scaled replicas against `PostgresCoalescedStore`, the shared `epoch_watermarks` table coordinates anti-rollback across the entire fleet:

- **Rolling `bundle_epoch` upgrades (`N` → `N + 1`, `revocation_epoch` unchanged):**
  - The Rust kernel grants a **1-epoch grace window** via an overflow-safe check (`bundle_epoch.saturating_add(1) < max_bundle_epoch` rejects in `crates/kest-kernel/src/engine.rs`). Once the first `N + 1` replica commits and advances `max_bundle_epoch` to `N + 1`, remaining `N` replicas can keep serving during the Kubernetes `RollingUpdate`. Any replica lagging by `2` or more epochs (`N - 1`) is rejected with `DenialCode.BUNDLE_ROLLBACK_DETECTED`.
  - Pass `previous_manifest_jws` and `previous_policy_jws` (epoch `N`) into `KestRuntime.from_bundle(...)` on new `N + 1` pods so active multi-turn sessions already pinned to epoch `N`'s `manifest_digest` continue cleanly on the new pods instead of failing with `BUNDLE_ROLLBACK_DETECTED`.
- **Emergency `revocation_epoch` cutoffs (`R` → `R + 1`):**
  - `revocation_epoch` has **zero grace window**: `revocation_epoch < max_revocation_epoch` fails immediately with `BUNDLE_ROLLBACK_DETECTED`, and `BundleRing.rotate(...)` clears `previous = None`.
  - As soon as any upgraded pod commits at `R + 1` (or an operator advances the watermark explicitly via `await store.update_epoch_watermarks(new_bundle_epoch, new_revocation_epoch, now_utc)`, which validates `now_utc` on PostgreSQL but persists post-lock `clock_timestamp()`), every un-upgraded pod and stale `Kest-Lineage` token across the fleet is fenced off immediately.
- **Keep clocks synchronized within `±60s`:** Every replica and the PostgreSQL server must run Network Time Protocol (NTP) for `bundle.evaluate()` and generated `session_id` timestamps. Store TTLs, leases, JWT ID (JTI) expiries, and pruning anchor to post-lock PostgreSQL `clock_timestamp()` (note: unseen `seq = 0` transactions read `clock_timestamp()` twice post-lock). **Warning:** do not pass `clock=` to `KestRuntime.from_bundle(...)` in production PostgreSQL deployments—it silently sets `_clock_override` and disables `clock_timestamp()` when `clock_override=None`.
- **Separate schema migration from pod startup:** Apply `kest db schema --backend postgres` via CI/CD or migration Job before deploying pods; runtime pods run zero DDL. See [PostgreSQL Stateless Deployments](/guides/postgres-deployments/).

## Common Pitfalls

- **Leaving `shadow_expires_at` unmonitored:** Treat `shadow_expires_at` like a TLS certificate expiry — alert before expiry and promote to `enforce` well ahead of the deadline so production doesn't hit `SHADOW_WINDOW_EXPIRED`.
- **Session TTL shorter than your shadow-window test:** Expired sessions are permanently sealed with `DenialCode.SESSION_LOCKED` (default `session_ttl_seconds=86_400`). In long-window tests that jump past `shadow_expires_at` on the same session, pass a matching `session_ttl_seconds` (e.g., `session_ttl_seconds=30 * 86_400`, as in `examples/snippets/shadow-to-enforce-rollout/main.py`).
- **Trying to "roll back" by re-deploying epoch `1`:** Rollback is blocked by design (`BUNDLE_ROLLBACK_DETECTED`). To revert a bad policy rule, **roll forward** with a higher `bundle_epoch` containing the fixed policy.
- **Pre-seeding `previous_*_jws` on restart:** Passing only one of `previous_manifest_jws` / `previous_policy_jws` to `KestRuntime.from_bundle(...)` fails closed with `BUNDLE_ROLLBACK_DETECTED`. If both are provided and `previous.revocation_epoch < current.revocation_epoch`, `previous` is silently dropped to `None`.

## Runnable Example & Next Steps

- **Full Shadow → Expired → Reload → Rollback Block → Enforced `CHINESE_WALL_CONFLICT` → Revocation → `explain_session`:** [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/)
- **Choosing a store & backend operations:** [Choosing a Store (SQLite vs. PostgreSQL)](/guides/choosing-a-store/) · [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) · [PostgreSQL Stateless Deployments](/guides/postgres-deployments/)
- **Next:** [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/)
