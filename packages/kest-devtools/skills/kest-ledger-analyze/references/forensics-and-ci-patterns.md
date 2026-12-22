# Forensics, Witness & CI Triage Patterns Reference

Exact CLI JSON contracts, Stage 1B precedence, and CI audit triage rules matching `kest_devtools` and `crates/kest-kernel/src/invariants.rs`.

## 1. CLI JSON Output Contracts

| Command | Key JSON Fields | Exit `1` Meaning |
| :--- | :--- | :--- |
| `kest verify --json` | `merkle_verified`, `verified_entries`, `sessions_verified`, `indeterminate_entries`, `segments_verified`, `segment_chain_verified`, `archived_prefix_sessions`, `completeness_scope`, `failures`, `witness_checks` | Tampered row, column mismatch, broken/missing `segment_meta` chain, `store_id`/`agent_id` mismatch, active-head mismatch, or truncated witness tail |
| `kest explain --json` | `session_id`, `events[*]`, `causal_summary` (`first_untrusted_entry_id`, `locked_coi_groups`, `denied_entry_id`, `denial_code`, `bundle_epoch_changes`, `session_state_complete`) | Missing session, `segment_meta` failure, or signature verification failure |
| `kest manifest verify --json` | `valid`, `bundle_epoch`, `revocation_epoch`, `error_code` | Invalid signature, expired bundle/shadow window, or missing `--agent` |
| `kest policy check --json` | `base_bundle_epoch`, `candidate_bundle_epoch`, `added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules`, `fixture_results` | Fixture regression (`actual != expected`) or epoch downgrade |
| `kest audit static --json` | `unwrapped_tools`, `unclassified_tools`, `wildcard_findings`, `fail_open_excepts`, `unguarded_permits`, `missing_max_depth`, `tool_classifications`, `findings` | Any bypass, wildcard, fail-open handler, or unwrapped tool |

*(Note: `explain` prefers `DENY` over `SHADOW_WOULD_DENY` when populating `causal_summary.denial_code`. `segment_chain_verified` is `null` for unrotated single-file `--ledger` runs and always `null` for `--pg-dsn-env` / `--jsonl` primary runs—even if a SQLite witness fails segment validation, which still populates `failures` and sets `merkle_verified: false`. On `--ledger` primary runs, it is `true`/`false` across rotated streams and witness segment checks.)*

## 2. Multi-Segment & Bidirectional Witness Verification Patterns

Both `kest verify` and `kest explain` accept single `.db` files, repeatable `--ledger` flags, flat `<db_path>.segments/` directories, and nested archive directories (`<archive_root>/<safe_agent>/<safe_store>/`):

```bash
# 1. Verify a complete archived stream (requires gen-000001; detects whole-segment deletion/reordering)
kest verify --ledger ./archive/secops-triage/store-triage --trust-bundle trust_bundle.json --json

# 2. Verify a live PVC .segments/ directory whose earlier generations were already archived and unlinked
kest verify --ledger /data/kest.db.segments --trust-bundle trust_bundle.json --allow-archived-prefix --json

# 3. Explain a session across rotated generations (add --allow-archived-prefix for partial live PVCs)
kest explain --ledger ./archive/secops-triage/store-triage --session-id <SESSION_ID> --trust-bundle trust_bundle.json --json
```

For cross-service flows (`secops-triage` → `secops-deployer`, or `research-lead` → `research-writer`), verify **both** directions offline to catch silent tail truncation on either ledger. `--witness-ledger` is repeatable and accepts rotated directories or files — files with `segment_meta` rows are grouped **globally by `store_id`** (`peer_ledger` labeled `<first_matching_witness_arg> (store_id=<store_id>)`):

```bash
# Cross-service witness checks (SQLite <-> SQLite, or cross-mode --witness-pg-dsn-env / --witness-jsonl)
kest verify --ledger ./archive/secops-triage/store-triage --witness-ledger ./archive/secops-deployer/store-deployer --trust-bundle trust_bundle.json --json
kest verify --ledger ./archive/secops-deployer/store-deployer --witness-ledger ./archive/secops-triage/store-triage --trust-bundle trust_bundle.json --json

# PostgreSQL live read-only & JSONL snapshot verification (completeness_scope: "active_heads_checked" | "intra_session_only")
kest verify --pg-dsn-env KEST_VERIFIER_DSN --schema kest --trust-bundle trust_bundle.json --json
kest verify --jsonl ledger.jsonl --session-state-jsonl session_state.jsonl --unpersisted-heads-jsonl unpersisted_handoff_heads.jsonl --trust-bundle trust_bundle.json --json
kest verify --ledger primary.db --witness-pg-dsn-env KEST_VERIFIER_DSN --witness-agent-id worker-agent --trust-bundle trust_bundle.json --json
```

*(When enabling PostgreSQL RLS on managed Postgres, ensure `kest_verifier_role` has permissive `kest_verifier_select_<table>` policies on all 8 `agent_id`-keyed tables, or `kest verify` / `kest explain` will vacuously read `0` rows. Export multi-file JSONL snapshots inside one `BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;` session.)*

### Multi-Segment Forensic Checks & Exit Codes

- **`--allow-archived-prefix` gating:** Only relaxes `generation == 1` and `seq == 0` checks per stream when `first_generation > 1` (requiring contiguous `base_seq + idx` and valid 64-char lowercase hex parent hashes). Unrotated or generation-1 streams still enforce `seq == 0`.
- **`session_state_complete` & `first_untrusted_entry_id`:** In `kest explain --json`, verify `causal_summary.session_state_complete == true` (meaning the highest-generation `session_state` row has `next_seq >= max_seq + 1`). If `session_state_complete` is `false`, `locked_coi_groups` or taint snapshots may be stale because the session was pruned or a newer segment is missing; fetch the complete archive stream before concluding `first_untrusted_entry_id` or `locked_coi_groups`.
- **Exit `1` vs Exit `2`:** Missing/empty paths, direct `.tmp` files, and a single `--ledger <dir>` spanning multiple subdirectories with distinct `store_id`s exit **`2`** (target `<archive_root>/<agent>/<store>/`). Tampered rows, invalid `seal_jws`, generation gaps, missing `gen-000001` prefix (without `--allow-archived-prefix`), or a `store_id`/`agent_id` mismatch inside a single directory or repeatable `--ledger` arguments emit JSON and exit **`1`**.

## 3. Stage 1B Runtime Precedence & Approval Override Matrix

Exact evaluation order in `crates/kest-kernel/src/invariants.rs`:

| Priority | Invariant | `DenialCode` | Clearable by `approval_jws`? |
| :--- | :--- | :--- | :--- |
| 1 | Session Lock / Conflicting Zones | `SESSION_LOCKED` | **No** (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| 2 | Manifest Capability Ceilings | `MANIFEST_CEILING_EXCEEDED` | **No** (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| 3 | Chinese Wall Conflict | `CHINESE_WALL_CONFLICT` | **No** (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| 4 | Confused Deputy | `CONFUSED_DEPUTY_BLOCK` | **Yes (single-use)** if signature, `args_sha256`, `session_id`, `agent_id`, `tool_id`, `jti`, and Cedar pass |
| 5 | Lethal Trifecta | `LETHAL_TRIFECTA_BLOCK` | **No** (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`) |
| 6 | Subagent Handoff & Quarantine | `SUBAGENT_UNCHARTERED` / `MAX_DEPTH_EXCEEDED` / `UPWARD_TAINT_REJECTED` | **No** |

**Session-lock note:** `POST_RESPONSE_ZONE_VIOLATION` locks the session in `enforce` mode; `UNTAGGED_MULTITENANT_RESPONSE` locks the session in **both `shadow` and `enforce` modes**.

## 4. Pre-Merge CI Audit Triage (`static` & `runtime`)

- **`kest audit static`** runs AST checks plus embedded Ruff rules `select = ["BLE001", "S110", "TID251"]`:
  - `TID251`: raw HTTP/socket (`requests`, `urllib`, `urllib3`, `http.client`, `aiohttp`, `httpcore`, `websockets`, `smtplib`, `ftplib`, `socket`, `asyncio.open_connection`, `httpx.AsyncClient`, `httpx.Client`, `httpx.{get,post,...}`), raw subprocess/exec (`subprocess`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pty.spawn`), `importlib.import_module`, and internal permit forgery (`kest_runtime._internal_io`, `kest_runtime.permit`).
  - `BLE001` / `S110`: bare `except Exception: pass` patterns that could swallow `KestDeniedError`.
  - Pass `--trust-bundle` whenever `--manifest` or `--policy` is a signed `.jws` file.
- **`kest audit runtime`** enables `kest_devtools.audit.runtime_tripwire`, hooking `sys.addaudithook`, `asyncio`, and `httpcore` to raise `TripwireViolationError` (`EXECUTION_PERMIT_MISSING (<file>:<line>)`) on unpermitted network/subprocess calls. Refuses `--noconftest` and `-p no:kest_devtools.audit.runtime_tripwire` (exit `2`).
