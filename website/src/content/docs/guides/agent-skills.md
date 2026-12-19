---
title: Bundled Agent Skills
description: Install and verify Kest's three built-in coding agent skills (kest-app-integrate, kest-policy-draft, kest-ledger-analyze) into Antigravity, Claude, Cursor, or Codex.
---

`kest-devtools` ships three portable agent skills packaged directly inside its Python wheel (`kest_devtools/_bundled_skills`). Installing them teaches your coding or SecOps agent how to integrate Kest, draft least-privilege policies, and triage ledgers using Kest's deterministic CLI commands instead of guessing.

## Installing & Verifying Skills

```bash
kest skills install --harness antigravity --dest .
# Supported harnesses: antigravity | claude | cursor | codex
```

Pass `--force` to overwrite previously installed versions. The installer writes all three skill directories plus `skills-checksums.sha256` so CI or developers can verify integrity offline.

## Included Skills & When to Use Them

| Skill | Use When | Commands It Drives |
| :--- | :--- | :--- |
| **`kest-app-integrate`** | Adding Kest to a new or existing FastAPI, HTTPX, LangGraph, DeepAgents, or FastMCP app | `KestRuntime`, adapters, `kest audit static`, `kest audit runtime` |
| **`kest-policy-draft`** | Authoring or updating `manifest.json` (`tool_registry`, `coi_groups`, `quarantine_schemas`) and `policy.cedar` | `kest manifest verify`, `kest policy check` |
| **`kest-ledger-analyze`** | Triaging a blocked production session or auditing an incident ledger (`kest.db`) | `kest verify` (+ `--witness-ledger`), `kest explain --json` |

### Typical Developer Workflows

1. **Onboarding an agent repo:** Run `kest skills install --harness cursor --dest .`, then ask your coding agent to apply `kest-app-integrate`. It wraps egress/MCP boundaries and validates zero bypasses via `kest audit static` and `kest audit runtime`.
2. **Tightening a policy change:** Invoke `kest-policy-draft` to add a tool classification or Cedar rule, add negative golden fixtures in `fixtures.json`, and run `kest policy check` before opening a PR.
3. **3 AM incident triage:** Give `kest-ledger-analyze` the session ID and read-only `kest.db` + `trust_bundle.json`. It verifies integrity with `kest verify` and extracts `first_untrusted_entry_id` and `denial_code` with `kest explain --json`.

## Common Pitfalls

- **Installing skills without `kest[cli]`:** Bundled skills live in `kest-devtools`. Ensure `uv add "kest[cli]"` or `pip install kest-devtools` is installed locally (keep it out of production containers).
- **Passing a nonexistent `--dest` directory:** Create the destination repository directory before invoking `kest skills install --dest <DIR>` (otherwise it exits `2`).
- **Skipping `--force` on upgrades:** Existing skill directories won't be overwritten unless `--force` is passed.

## Runnable Example & Next Steps

- **Automated `kest skills install` verification checking all 3 skills + `skills-checksums.sha256`:** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Next:** [End-to-End Examples](/guides/examples/)
