# Forensics, Witness & CI Triage Patterns Reference

Exact CLI JSON contracts, Stage 1B precedence, and CI audit triage rules matching `kest_devtools` and `crates/kest-kernel/src/invariants.rs`.

## 1. CLI JSON Output Contracts

| Command | Key JSON Fields | Exit `1` Meaning |
| :--- | :--- | :--- |
| `kest verify --json` | `merkle_verified`, `verified_entries`, `sessions_verified`, `indeterminate_entries`, `failures`, `witness_checks` | Tampered row, column mismatch, or truncated witness tail |
| `kest explain --json` | `session_id`, `events[*]`, `causal_summary` (`first_untrusted_entry_id`, `locked_coi_groups`, `denied_entry_id`, `denial_code`, `bundle_epoch_changes`) | Missing session or signature verification failure |
| `kest manifest verify --json` | `valid`, `bundle_epoch`, `revocation_epoch`, `error_code` | Invalid signature, expired bundle/shadow window, or missing `--agent` |
| `kest policy check --json` | `base_bundle_epoch`, `candidate_bundle_epoch`, `added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules`, `fixture_results` | Fixture regression (`actual != expected`) or epoch downgrade |
| `kest audit static --json` | `unwrapped_tools`, `unclassified_tools`, `wildcard_findings`, `fail_open_excepts`, `unguarded_permits`, `missing_max_depth`, `findings` | Any bypass, wildcard, fail-open handler, or unwrapped tool |

*(Note: `explain` prefers `DENY` over `SHADOW_WOULD_DENY` when populating `causal_summary.denial_code`.)*

## 2. Bidirectional Witness Verification Pattern

For cross-service flows (`secops-triage` → `secops-deployer`, or `research-lead` → `research-writer`), verify **both** directions offline to catch silent tail truncation on either ledger:

```bash
kest verify --ledger triage.db --witness-ledger deployer.db --trust-bundle trust_bundle.json --json
kest verify --ledger deployer.db --witness-ledger triage.db --trust-bundle trust_bundle.json --json
```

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
