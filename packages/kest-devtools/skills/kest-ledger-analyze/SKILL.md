---
name: kest-ledger-analyze
description: >-
  Investigate Kest v2 policy denials, Chinese Wall locks, bundle epoch rollouts,
  and audit ledger integrity offline during 3 AM incident triage or compliance audits.
  Use when diagnosing CAPABILITY_UNAVAILABLE responses, OTel alerts with kest.entry_id,
  or verifying SQLite WAL ledgers via kest verify, kest explain, and kest manifest verify.
---

# Kest Ledger Analyze — Offline Incident Triage & Compliance Audit

Use this skill to investigate blocked calls, trace causal taint/zone sequences, and verify cryptographic ledger integrity completely offline.

## Forensics & Triage Pattern References

- [Forensics, Witness & CI Triage Patterns](references/forensics-and-ci-patterns.md) — Exact CLI JSON output contracts, bidirectional `--witness-ledger` verification, Stage 1B precedence & Approval Override Matrix, and `kest audit static`/`runtime` triage rules.

## Security & Privacy Guardrails

- **Read-Only Offline Inspection:** Only run `kest verify`, `kest explain`, and `kest manifest verify` against existing ledger databases, `trust_bundle.json`, and signed bundles. Never request or read private signing keys (`*_priv.pem`).
- **Payload-Free Output:** Signed Kest ledger entries (`application/kest-entry+jws`) contain only SHA-256 digests, timestamps, hashes, closed denial codes, and manifest-declared IDs—never raw prompts, tool arguments, or secrets. Treat any external user text separately.
- **No Signature Bypass:** Never accept unverified rows if `kest verify` reports signature failures, column mismatches, or witness tail truncation.

## Triage Workflow (From PagerDuty / OTel Alert)

Collect `trace_id`, `kest.entry_id`, `kest.denial_code`, and `session_id` from telemetry, then execute these three steps:

1. **Verify Cryptographic Ledger Integrity:**
   ```text
   kest verify --ledger <path/to/kest.db> --trust-bundle <path/to/trust_bundle.json> --json
   ```
   For stateless PostgreSQL deployments, replace `--ledger` with `--pg-dsn-env <ENV_VAR>` (`--schema kest`) or offline `--jsonl <ledger.jsonl>` (plus optional `--session-state-jsonl` / `--unpersisted-heads-jsonl`). For multi-service flows with `HandoffOut` -> `HandoffIn`, pass peer witnesses via `--witness-ledger <peer.db>`, `--witness-pg-dsn-env <ENV_VAR>`, or `--witness-jsonl <peer.jsonl>` (use `--witness-agent-id <ID>` to disambiguate co-resident partitions). Check `completeness_scope` (`"active_heads_checked"` vs `"intra_session_only"`).
   - Exit `0`: `merkle_verified == true` (`indeterminate_entries` are valid crash-recovery markers unless `failures` is non-empty).
   - Exit `1`: Check `failures` and `witness_checks` for tampered rows or truncated peer tails.
   - Exit `2`: Missing file, bad JSON, invalid SQLite schema, invalid `--pg-dsn-env`/`--schema`, missing `kest-devtools[postgres]`, or unsorted/non-seekable JSONL.

2. **Reconstruct Causal Session Timeline:**
   ```text
   kest explain --ledger <path/to/kest.db> --session-id <session_id> --limit 50 --trust-bundle <path/to/trust_bundle.json> --json
   ```
   Replace `--ledger` with `--pg-dsn-env <ENV_VAR>` (`--schema kest`) or `--jsonl <ledger.jsonl>` when triaging PostgreSQL deployments, and pass `--agent-id <ID>` if multiple agent partitions share `session_id`.
   Inspect `causal_summary` and `events`:
   - `causal_summary.first_untrusted_entry_id`: Earliest entry that introduced `untrusted_input` taint into the lineage scope.
   - `causal_summary.locked_coi_groups`: Active Chinese Wall conflicts locked on the session (e.g. `{"clients": "Client_A"}`).
   - `causal_summary.denied_entry_id` / `denial_code`: Blocking event and closed enum code.
   - `causal_summary.bundle_epoch_changes`: Mid-run or cross-session bundle epoch shifts (`bundle_epoch_changes`).
   - `events[*].matched_cedar_rule_ids`: Exact `kest:invariant:*` or `@id("org:...")` Cedar rule IDs.

3. **Verify Bundle & Agent Charter State:**
   ```text
   kest manifest verify --manifest <manifest.jws> --policy <policy.jws> --agent <agent_id> --trust-bundle <trust_bundle.json> --json
   ```
   Confirm `valid == true`, `bundle_epoch`, `revocation_epoch`, and whether `enforcement_mode` is `enforce` or time-bounded `shadow`.

## Denial Code Quick Triage Reference

| Denial Code | Causal Root Cause | Next Investigation Step |
| :--- | :--- | :--- |
| `LETHAL_TRIFECTA_BLOCK` | `untrusted_input` + sensitive access before egress | Check `first_untrusted_entry_id`; verify if tool needs egress or a quarantined sub-agent |
| `CONFUSED_DEPUTY_BLOCK` | Privileged mutation attempted without approval while tainted | Check `first_untrusted_entry_id`; require signed approval receipt (`application/kest-approval+jws`) |
| `CHINESE_WALL_CONFLICT` | Tool/handoff crosses mutually exclusive `coi_groups` | Inspect `locked_coi_groups` and concurrent fan-out branches |
| `POST_RESPONSE_ZONE_VIOLATION` | Unscoped `two_phase` tool returned conflicting zone | Session locked immediately; inspect `tool_id` and `request_arg_pointer` |
| `SESSION_LOCKED` | Follow-up call on already locked session | Inspect earlier `DENY`/`POST_RESPONSE_ZONE_VIOLATION` or expired lease `INDETERMINATE` |
| `TOKEN_ROLLBACK_DETECTED` | Replay of PoP `jti` or pre-fork state without committed taint | Check cross-service PoP key/clock hygiene and state store parity |
| `BUNDLE_ROLLBACK_DETECTED` | Stale `bundle_epoch` or revoked `revocation_epoch` | Check `bundle_epoch_changes` and deploy latest org-signed bundle |
| `SHADOW_WINDOW_EXPIRED` | `shadow_expires_at` passed before transition to `enforce` | Run `kest manifest verify --agent <id> --json`; promote to signed `enforce` bundle |
| `APPROVAL_REPLAYED` / `APPROVAL_ARGS_MISMATCH` | Single-use approval `jti` reused or args tampered | Verify `approval_jti` uniqueness and JCS canonical argument digest |
| `CEDAR_DEFAULT_DENY` | No org `@id("org:...")` `permit` rule matched clean call | If legitimate low-risk tool, escalate to policy drafting (Milestone 2 `kest policy check`) |

## Exit Code Contract

- `0`: Verified clean (`merkle_verified == true` / valid manifest).
- `1`: Cryptographic failure, tamper/truncation detected, session missing/tampered, or policy/manifest violation.
- `2`: Usage error, missing path, invalid `--limit`, or unreadable file/database.
