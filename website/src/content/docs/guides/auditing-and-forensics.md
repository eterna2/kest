---
title: Auditing, CI Gates & Forensics
description: Gate pull requests with kest manifest verify, kest policy check, kest audit static, and kest audit runtime — then investigate incidents offline with kest verify and kest explain.
---

Kest splits assurance into two workflows: **Pre-Merge CI Gates** (catch bypassed tools, banned HTTP imports, and widened policies before shipping) and **Offline Forensics** (prove ledger integrity and inspect causal timelines with only `kest.db` and `trust_bundle.json`).

---

## Part 1: Pre-Merge CI Gates

### 1. Verify Signed Bundles (`kest manifest verify`)

```bash
kest manifest verify \
  --manifest ./bundle/manifest.jws \
  --policy ./bundle/policy.jws \
  --trust-bundle ./trust_bundle.json \
  --agent secops-triage \
  --json
```

Exits `0` only when signatures, schema, Cedar compilation, and the optional `--agent` charter/shadow-window checks pass.

### 2. Diff Policies & Replay Golden Fixtures (`kest policy check`)

```bash
kest policy check \
  --base ./prod-bundle \
  --candidate ./candidate-bundle \
  --fixtures ./fixtures.json \
  --trust-bundle ./trust_bundle.json \
  --out ./kest-policy-diff.json \
  --json
```

Reports `added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules`, and per-fixture outcomes. Exits **`1`** if any golden fixture regresses or if `bundle_epoch` / `revocation_epoch` drops.

### 3. Static Bypass & Egress Scan (`kest audit static`)

```bash
kest audit static \
  --target ./my-agent \
  --manifest ./bundle/manifest.jws \
  --policy ./bundle/policy.jws \
  --trust-bundle ./trust_bundle.json \
  --inventory ./kest-inventory.json \
  --json
```

Under the hood, `kest audit static` combines AST inspection with an embedded Ruff check (`select = ["BLE001", "S110", "TID251"]`) that blocks:

- **Raw HTTP & socket egress (`TID251`):** `requests`, `urllib`, `urllib3`, `http.client`, `aiohttp`, `httpcore`, `websockets`, `smtplib`, `ftplib`, `socket`, `asyncio.open_connection`, `httpx.AsyncClient`, `httpx.Client`, and top-level `httpx.{get,post,...}` (must use `create_kest_async_client`).
- **Unwrapped subprocess & spawn calls (`TID251`):** `subprocess`, `asyncio.create_subprocess_*`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty.spawn`.
- **Internal permit tampering (`TID251`):** `kest_runtime.permit._ACTIVE_PERMIT`, direct `ExecutionPermit` instantiation, `kest_runtime._internal_io`, and dynamic `importlib.import_module`.
- **Swallowed exceptions (`BLE001`, `S110`):** Bare `except Exception: pass` patterns that could hide a `KestDeniedError`.

### 4. Dynamic Pytest Tripwire (`kest audit runtime`)

```bash
kest audit runtime tests/ -v
```

Runs `pytest` with the `kest_devtools.audit.runtime_tripwire` plugin enabled. It hooks `sys.addaudithook`, `asyncio`, and `httpcore` to fail any test that opens raw sockets, DNS lookups, HTTP requests, or subprocesses **without** a valid, intent-flushed `ExecutionPermit` (raising `TripwireViolationError` with `EXECUTION_PERMIT_MISSING` and the exact `file:line`). Passing `--noconftest` or `-p no:kest_devtools.audit.runtime_tripwire` is explicitly rejected (exit `2`).

---

## Part 2: Offline Forensics & Incident Response

### 1. Cryptographic Integrity Check (`kest verify`)

Single-ledger verification:

```bash
kest verify --ledger primary.db --trust-bundle trust_bundle.json --json
```

Cross-service peer witness verification (detects silent tail truncation on cooperating services):

```bash
kest verify \
  --ledger primary.db \
  --witness-ledger worker.db \
  --trust-bundle trust_bundle.json \
  --json
```

Verifies every JWS entry signature, SQLite column consistency, signed `segment_meta` generation chains, and per-session Merkle DAG chain completely offline. `--ledger` and `--witness-ledger` are repeatable and accept single `.db` files, flat `<db_path>.segments/` directories, or nested archive trees (`<agent>/<store>/`). Pass `--allow-archived-prefix` when inspecting a live `.segments/` directory whose earlier generations were already archived and unlinked (applied per stream only when `first_generation > 1`). Check `segments_verified` and `segment_chain_verified` (`true` / `false` / `null`) in the JSON output. Exits non-zero if any entry is tampered with, missing, or truncated.

### 2. Payload-Free Causal Timeline (`kest explain`)

```bash
kest explain \
  --ledger primary.db \
  --session-id sess-ma-diligence \
  --trust-bundle trust_bundle.json \
  --limit 50 \
  --json
```

`--ledger` also accepts repeatable `.db` files and rotated directories (with optional `--allow-archived-prefix`). Emits a bounded, payload-free projection (`entry_id`, `seq`, `event_kind`, `action_kind`, `tool_id`, `zone_id`, `denial_code`, `matched_cedar_rule_ids`, `bundle_epoch`, `approval_jti`) plus `causal_summary`:

- `first_untrusted_entry_id`: exact ledger row that first tainted the session.
- `locked_coi_groups`: active Chinese Wall zone locks.
- `denied_entry_id` & `denial_code`: first `DENY` (or `SHADOW_WOULD_DENY` if no hard deny occurred).
- `bundle_epoch_changes`: live `reload_bundle` transitions observed mid-session.
- `session_state_complete`: `true` only when `session_state` from the highest generation containing the session covers `next_seq >= max_seq + 1`.

## Common Pitfalls

- **Treating `kest audit static` as a replacement for `kest audit runtime`:** Static scanning catches direct imports and swallowed exceptions; `kest audit runtime` catches transitive libraries invoking `socket`/`subprocess` at runtime. Run both in CI.
- **Passing signed `.jws` files without `--trust-bundle`:** `kest audit static` requires `--trust-bundle` whenever `--manifest` or `--policy` is a signed `.jws` file (unsigned `manifest.json` + `policy.cedar` pairs compile with ephemeral keys).
- **Disabling the tripwire plugin in `pytest`:** `kest audit runtime` enforces exit `2` if `--noconftest` or `-p no:kest_devtools.audit.runtime_tripwire` is passed.

## Runnable Examples & Next Steps

- **Every CLI CI gate end-to-end (`dev-keygen`, `manifest verify`, `policy check`, `audit static`, `audit runtime`, `skills install`):** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Bidirectional `--witness-ledger` verification + `kest explain` canary check:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) · [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Multi-segment rotation, archival & cold-PVC restore:** [SQLite Ledger Operations](/guides/sqlite-ledger-operations/)
- **Engineering Deep Dive:** [Tamper-Evident Forensics with Merkle DAGs](/blog/tamper-evident-agent-forensics-merkle-dags/)
- **Next:** [SQLite Ledger Operations](/guides/sqlite-ledger-operations/)
