---
title: Shadow Mode, Rollout & Revocation
description: Roll out new policies safely with time-bounded shadow mode, rotate bundles zero-downtime with BundleRing, block rollbacks, and revoke compromised keys immediately.
---

Flipping a brand-new policy straight to `enforce` on production agents can break unexpected legitimate workflows. Kest gives teams a **time-bounded Shadow Mode**, **zero-downtime `BundleRing` hot-reload**, **monotonic anti-rollback**, and **instant key revocation** — all enforced by the Rust kernel.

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

- **Before `shadow_expires_at`:** Policy violations (e.g., reading `Client_A` then `Client_B` in the same session) execute as **`ShadowAllow`**, logging `SHADOW_WOULD_DENY` events in `kest.db` so you can audit impact with `kest explain`.
- **After `shadow_expires_at`:** Shadow mode **never stays open forever**. Kest fails closed immediately with `DenialCode.SHADOW_WINDOW_EXPIRED` (even on benign tools like `read_public_feed`).

## 2. Zero-Downtime Upgrade (`reload_bundle`)

When ready to enforce, sign a new manifest + policy bundle with `bundle_epoch` incremented (`1` → `2`) and `"enforcement_mode": "enforce"`, then reload live without restarting the process:

```python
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

After upgrading to `bundle_epoch=2` (`enforce`), verify that previously shadow-allowed conflicts now hard-deny on fresh sessions:

```python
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

When deploying horizontally scaled replicas against `PostgresCoalescedStore`:

- **Keep clocks synchronized within `±60s`:** Every replica and the PostgreSQL server must run NTP for `bundle.evaluate()` and generated `session_id` timestamps. Store TTLs, leases, JTI expiries, and pruning anchor to PostgreSQL `clock_timestamp()` once per transaction.
- **Roll `bundle_epoch` / `revocation_epoch` monotonically:** Shared `epoch_watermarks` prevent older replicas from downgrading active epochs during rolling deployments (`BUNDLE_ROLLBACK_DETECTED`). Call `runtime.reload_bundle(...)` on each replica (or roll out new pods with the higher epoch).
- **Separate schema migration from pod startup:** Apply `kest db schema --backend postgres` via CI/CD or migration Job before deploying pods; runtime pods run zero DDL. See [PostgreSQL Stateless Deployments](/guides/postgres-deployments/).

## Common Pitfalls

- **Leaving `shadow_expires_at` unmonitored:** Treat `shadow_expires_at` like a TLS certificate expiry — alert before expiry and promote to `enforce` well ahead of the deadline so production doesn't hit `SHADOW_WINDOW_EXPIRED`.
- **Session TTL shorter than your shadow-window test:** Expired sessions are permanently sealed with `DenialCode.SESSION_LOCKED` (default `session_ttl_seconds=86_400`). In long-window tests that jump past `shadow_expires_at` on the same session, pass a matching `session_ttl_seconds` (e.g., `session_ttl_seconds=30 * 86_400`, as in `examples/shadow-to-enforce-rollout/main.py`).
- **Trying to "roll back" by re-deploying epoch `1`:** Rollback is blocked by design (`BUNDLE_ROLLBACK_DETECTED`). To revert a bad policy rule, **roll forward** with a higher `bundle_epoch` containing the fixed policy.
- **Pre-seeding `previous_*_jws` on restart:** Passing only one of `previous_manifest_jws` / `previous_policy_jws` to `KestRuntime.from_bundle(...)` fails closed with `BUNDLE_ROLLBACK_DETECTED`.

## Runnable Example & Next Steps

- **Full Shadow → Expired → Reload → Rollback Block → Enforced `CHINESE_WALL_CONFLICT` → Revocation → `explain_session`:** [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/)
- **Long-running pod storage, rotation & SIEM tailing:** [SQLite Ledger Operations](/guides/sqlite-ledger-operations/)
- **Stateless multi-replica PostgreSQL deployments:** [PostgreSQL Stateless Deployments](/guides/postgres-deployments/)
- **Next:** [Auditing, CI Gates & Forensics](/guides/auditing-and-forensics/)
