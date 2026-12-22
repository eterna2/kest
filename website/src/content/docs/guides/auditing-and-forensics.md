---
title: Auditing, CI Gates & Forensics
description: Gate pull requests with kest manifest verify, kest policy check, kest audit static, and kest audit runtime — then investigate incidents offline with kest verify and kest explain.
---

Kest splits assurance into two workflows: **Pre-Merge CI Gates** (catch bypassed tools, banned HTTP imports, and widened policies before shipping) and **Offline & Read-Only Forensics** (prove ledger integrity and inspect causal timelines from SQLite `.db` files/archives, read-only PostgreSQL via `--pg-dsn-env`, or JSON Lines (JSONL) snapshot exports via `--jsonl` — using only `trust_bundle.json`). For PostgreSQL schema provisioning before deployment, use `kest db schema --backend postgres [--schema kest] [--partitioned]` (see [PostgreSQL Stateless Deployments](/guides/postgres-deployments/)).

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

Reports `added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules`, and per-fixture outcomes. `--base` requires signed `.jws` files, while `--candidate` accepts either unsigned `manifest.json` + `policy.cedar` or signed `.jws` files. Exits **`1`** if any golden fixture regresses or if `bundle_epoch` / `revocation_epoch` drops—**non-empty `widened_cedar_rules` still exits `0`**, so CI gates must inspect the JSON diff to fail on unwanted widenings.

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

Under the hood, `kest audit static` combines Abstract Syntax Tree (AST) inspection with an embedded Ruff check (`select = ["BLE001", "S110", "TID251"]`), emitting `tool_classifications` alongside findings in `--json` output, and blocks:

- **Raw HTTP & socket egress (`TID251`):** `requests`, `urllib`, `urllib3`, `http.client`, `aiohttp`, `httpcore`, `websockets`, `smtplib`, `ftplib`, `socket`, `asyncio.open_connection`, `httpx.AsyncClient`, `httpx.Client`, and top-level `httpx.{get,post,...}` (must use `create_kest_async_client`).
- **Unwrapped subprocess & spawn calls (`TID251`):** `subprocess`, `asyncio.create_subprocess_*`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty.spawn`.
- **Internal permit tampering (`TID251`):** `kest_runtime.permit._ACTIVE_PERMIT`, direct `ExecutionPermit` instantiation, `kest_runtime._internal_io`, and dynamic `importlib.import_module`.
- **Swallowed or overly broad exceptions (`BLE001`, `S110`):** `BLE001` flags blind `except Exception` handlers (even when logging or returning a fallback), and `S110` flags `try-except-pass` blocks—either of which could hide a `KestDeniedError`.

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

Verifies every JWS entry signature, SQLite column consistency, signed `segment_meta` generation chains, and per-session Merkle DAG chain completely offline. `--ledger` and `--witness-ledger` are repeatable and accept single `.db` files, flat `<db_path>.segments/` directories, or nested archive trees (`<agent>/<store>/`). Pass `--allow-archived-prefix` when inspecting a live `.segments/` directory whose earlier generations were already archived and unlinked (applied per stream only when `first_generation > 1`). Check `segments_verified`, `segment_chain_verified` (`true` / `false` / `null`), `archived_prefix_sessions`, and `completeness_scope` (`"active_heads_checked"` or `"intra_session_only"`) in the JSON output. Exits non-zero if any entry is tampered with, missing, or truncated.

### PostgreSQL & JSONL Snapshot Verification (`--pg-dsn-env` / `--jsonl`)

For stateless multi-replica deployments using `PostgresCoalescedStore`, install `kest[cli,postgres]` (or `kest-devtools[postgres]`) and verify directly from a read-only `kest_verifier_role` data source name (DSN) environment variable (executes in a single `REPEATABLE READ READ ONLY` transaction with `prepare_threshold=None`) or from standard JSONL export files.

PostgreSQL and JSONL runs also accept scope and window filters (`--agent-id`, `--session-id`, `--since`, `--until`) and `--witness-schema` (for `--witness-pg-dsn-env`, defaulting to `--schema`). Co-resident mutual `A <-> B` cyclic handoffs within the same PostgreSQL/JSONL snapshot verify in one Rust pass each and fail closed if any cyclic peer fails signature, column, or chain verification.

```bash
# Direct read-only PostgreSQL verification
kest verify \
  --pg-dsn-env KEST_VERIFIER_DSN \
  --schema kest \
  --trust-bundle trust_bundle.json \
  --json

# Cross-mode witness verification (SQLite primary + PostgreSQL or JSONL witness)
kest verify \
  --ledger primary.db \
  --witness-pg-dsn-env KEST_VERIFIER_DSN \
  --witness-agent-id worker-agent \
  --trust-bundle trust_bundle.json \
  --json
```

To export a consistent snapshot from PostgreSQL (RDS, Aurora, Lakebase, Supabase, Neon, or OSS PostgreSQL) without installing Kest on the database host, export `ledger_entries` (and optionally `session_state` and `unpersisted_handoff_heads`) inside one `REPEATABLE READ READ ONLY` transaction into separate JSONL files. Keep `COLLATE "C"` on every `ORDER BY` clause because `kest verify --jsonl` validates Python Unicode codepoint sort order:

```sql
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
\t
\a
\o ledger.jsonl
SELECT row_to_json(t) FROM (
  SELECT created_at_utc, entry_id, agent_id, worker_instance_id, session_id, seq,
         parent_hashes_json, event_kind, denial_code, entry_sha256, jws_compact, trace_id
  FROM kest.ledger_entries
  ORDER BY agent_id COLLATE "C", session_id COLLATE "C", seq
) t;
\o session_state.jsonl
SELECT row_to_json(t) FROM (
  SELECT agent_id, session_id, next_seq, tip_hash, expires_at_utc, root_hash,
         scope_taints_json, coi_locks_json, state_version
  FROM kest.session_state
  ORDER BY agent_id COLLATE "C", session_id COLLATE "C"
) t;
\o unpersisted_handoff_heads.jsonl
SELECT row_to_json(t) FROM (
  SELECT agent_id, session_id, root_hash, next_seq, tip_hash, expires_at_utc
  FROM kest.unpersisted_handoff_heads
  ORDER BY agent_id COLLATE "C", session_id COLLATE "C"
) t;
\o
COMMIT;
```

Then verify offline with:

```bash
kest verify \
  --jsonl ledger.jsonl \
  --session-state-jsonl session_state.jsonl \
  --unpersisted-heads-jsonl unpersisted_handoff_heads.jsonl \
  --trust-bundle trust_bundle.json \
  --json
```

You can also pass `--witness-jsonl snapshot.jsonl` with optional `--witness-agent-id`. Check `completeness_scope` in the JSON output: `"active_heads_checked"` means active `session_state` (and `unpersisted_handoff_heads` when present) were verified without `--since`/`--until` filtering; `"intra_session_only"` indicates session-state completeness was unavailable or time-filtered (`--since`/`--until`, omitted `--session-state-jsonl`, or SQLite primary mode). See [PostgreSQL Stateless Deployments](/guides/postgres-deployments/) for full role and partitioning setup.

### What Each Verification Mechanism Proves in Production

| Mechanism / Output Field | What It Detects | What It Does **Not** Detect Alone |
| :--- | :--- | :--- |
| `completeness_scope: "intra_session_only"` | Tampered JWS signatures, column mismatches, intra-session gaps, duplicate `seq` | Dropped tail entries on active sessions or deleted whole sessions |
| `completeness_scope: "active_heads_checked"` | All of the above, plus orphan heads, truncated active tails, extra rows beyond `next_seq`, `tip_hash`/`root_hash` mismatches, and duplicate keys across `session_state` and `unpersisted_handoff_heads` | Privileged whole-session deletion (removing both `ledger_entries` and `session_state`) or full-DB rollback |
| SQLite `segment_chain_verified: true` | Deleted, reordered, or tampered `gen-*.db` segments and missing `gen-000001.db` prefix (unless `--allow-archived-prefix`) | Total PVC loss or full-volume rollback |
| Bidirectional `--witness-*` | Silent tail truncation on a cooperating peer service after `HandoffIn` | Sessions that never crossed a peer boundary |
| External immutable Security Information and Event Management (SIEM) / Write-Once-Read-Many (WORM) / Lakebase Synced Tables (e.g., via Write-Ahead Log change data capture / WAL CDC or OpenTelemetry / OTel) | Privileged whole-session deletion and full-DB rollback | Must be reconciled against out-of-band retention policies |

### 2. Payload-Free Causal Timeline (`kest explain`)

```bash
kest explain \
  --ledger primary.db \
  --session-id sess-ma-diligence \
  --trust-bundle trust_bundle.json \
  --limit 50 \
  --json
```

`--ledger` also accepts repeatable `.db` files and rotated directories (with optional `--allow-archived-prefix`), or swap it for `--pg-dsn-env <ENV_VAR>` (`--schema kest`) or `--jsonl <SNAPSHOT_PATH>` (with optional `--session-state-jsonl`, which requires `scope_taints_json`, `coi_locks_json`, and `state_version` in addition to the 6 `kest verify` keys). When multiple `agent_id` partitions share a `session_id` (common after `handoff_in` in PostgreSQL), pass `--agent-id <ID>` to disambiguate. Emits a bounded, payload-free projection (`entry_id`, `seq`, `event_kind`, `action_kind`, `tool_id`, `zone_id`, `denial_code`, `matched_cedar_rule_ids`, `bundle_epoch`, `approval_jti`) plus `causal_summary`:

- `first_untrusted_entry_id`: exact ledger row that first tainted the session.
- `locked_coi_groups`: active Chinese Wall zone locks.
- `denied_entry_id` & `denial_code`: first `DENY` (or `SHADOW_WOULD_DENY` if no hard deny occurred).
- `bundle_epoch_changes`: live `reload_bundle` transitions observed mid-session.
- `session_state_complete`: `true` only when `session_state` from the highest generation containing the session covers `next_seq >= max_seq + 1`.

## Common Pitfalls

- **Treating `kest audit static` as a replacement for `kest audit runtime`:** Static scanning catches direct imports and swallowed exceptions; `kest audit runtime` catches transitive libraries invoking `socket`/`subprocess` at runtime. Run both in CI.
- **Passing signed `.jws` files without `--trust-bundle`:** `kest audit static` requires `--trust-bundle` whenever `--manifest` or `--policy` is a signed `.jws` file (unsigned `manifest.json` + `policy.cedar` pairs compile with ephemeral keys).
- **Disabling the tripwire plugin in `pytest`:** `kest audit runtime` enforces exit `2` if `--noconftest` or `-p no:kest_devtools.audit.runtime_tripwire` is passed.
- **Enabling PostgreSQL Row Level Security (RLS) without `kest_verifier_select_<table>` policies:** Managed PostgreSQL non-superusers cannot hold `BYPASSRLS` (the privilege that skips RLS policies); without permissive `FOR SELECT TO kest_verifier_role USING (true)` policies on all 8 `agent_id`-keyed tables, `kest verify` and `kest explain` vacuously read `0` rows.
- **Exporting JSONL files outside one `REPEATABLE READ READ ONLY` snapshot:** Running separate `psql` queries without a shared snapshot lets concurrent writes skew `session_state` vs. `ledger_entries` and trigger false active-head failures.

## Runnable Examples & Next Steps

- **Every CLI CI gate end-to-end (`dev-keygen`, `manifest verify`, `policy check`, `audit static`, `audit runtime`, `skills install`):** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Bidirectional `--witness-ledger` verification + `kest explain` canary check:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/) · [Enterprise Research Agent (E2E)](/examples/research-agent/) · [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)
- **Choosing a store & backend operations:** [Choosing a Store (SQLite vs. PostgreSQL)](/guides/choosing-a-store/) · [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) · [PostgreSQL Stateless Deployments](/guides/postgres-deployments/)
- **Engineering Deep Dive:** [Tamper-Evident Forensics with Merkle DAGs](/blog/tamper-evident-agent-forensics-merkle-dags/)
- **Next:** [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/)
