# Shadow Mode, Rollout & BundleRing Reference

Zero-downtime policy promotion, anti-rollback, and emergency revocation patterns matching `examples/shadow-to-enforce-rollout/main.py` and `kest_runtime.runtime.BundleRing`.

## 1. Time-Bounded Shadow Mode

Configure an agent charter with `"enforcement_mode": "shadow"` and a mandatory Unix timestamp expiry `"shadow_expires_at"`:

```json
"agents": {
  "research-lead": {
    "enforcement_mode": "shadow",
    "shadow_expires_at": 1800604800,
    "allowed_tools": ["read_client_a_memo", "read_client_b_memo", "read_public_feed"],
    "max_depth": 1
  }
}
```

- **Before `shadow_expires_at`:** Violations (e.g., conflicting COI reads) proceed as `ShadowAllow` and emit `SHADOW_WOULD_DENY` ledger events inspectable with `kest explain`.
- **After `shadow_expires_at`:** Shadow mode **fails closed** immediately with `DenialCode.SHADOW_WINDOW_EXPIRED` (even on benign tools). Never leave shadow expiry unmonitored.

## 2. Zero-Downtime Upgrade (`reload_bundle`) & Grace Slot

Sign a new bundle with incremented `bundle_epoch` (`1` → `2`) and `"enforcement_mode": "enforce"`, then reload in-process:

```python
from kest import DenialCode, KestDeniedError

runtime.reload_bundle(m2_jws, p2_jws)
assert runtime.ring.current.bundle_epoch == 2
assert runtime.ring.previous is not None  # grace slot kept for in-flight sessions

# Rollback to epoch 1 is unconditionally blocked
try:
    runtime.reload_bundle(m1_jws, p1_jws)
except KestDeniedError as exc:
    assert exc.code is DenialCode.BUNDLE_ROLLBACK_DETECTED
```

- To revert a bad policy, **roll forward** with a higher `bundle_epoch` containing the fixed policy.
- Passing only one of `previous_manifest_jws` / `previous_policy_jws` to `KestRuntime.from_bundle(...)` fails closed with `BUNDLE_ROLLBACK_DETECTED`.

## 3. Verify Enforce Cutover on a Fresh Session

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

When a signing key or workload credential is compromised, increment **both** `bundle_epoch` and `revocation_epoch`:

```python
runtime.reload_bundle(m3_jws, p3_jws)
assert runtime.ring.current.revocation_epoch == 2
assert runtime.ring.previous is None  # grace slot cleared IMMEDIATELY
```

Clearing `runtime.ring.previous` guarantees no in-flight session can continue authenticating against revoked credentials.

## 5. Stateless Multi-Replica Fleet Rollouts (`PostgresCoalescedStore`)

- **Out-of-band DDL:** Run `kest db schema --backend postgres --schema kest [--partitioned] | psql "$MIGRATION_DSN"` before deploying pods; runtime pods run zero DDL.
- **Rolling `bundle_epoch` (`N` -> `N + 1`, `revocation_epoch` unchanged):** The Rust kernel allows a 1-epoch grace window (`bundle_epoch + 1 >= max_bundle_epoch`) during `RollingUpdate`. Pass `previous_manifest_jws` and `previous_policy_jws` (epoch `N`) into `KestRuntime.from_bundle(...)` on new `N + 1` pods so active sessions pinned to epoch `N` keep running.
- **Emergency `revocation_epoch` (`R` -> `R + 1`):** Zero grace window (`revocation_epoch < max_revocation_epoch` fails with `BUNDLE_ROLLBACK_DETECTED`, clearing `previous = None`). Advancing `epoch_watermarks` (via commit or `await store.update_epoch_watermarks(...)`) fences off un-upgraded replicas and stale `Kest-Lineage` tokens immediately.
- **Probes & clocks:** Keep `/livez` DB-free and wire `/readyz` to `await store.check_readiness()`. Maintain `±60s` pod NTP sync; store TTLs/leases anchor to post-lock PostgreSQL `clock_timestamp()`.
