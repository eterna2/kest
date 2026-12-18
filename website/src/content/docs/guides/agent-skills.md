---
title: Bundled Agent Skills
description: Install and use Kest's three built-in coding agent skills (kest-ledger-analyze, kest-policy-draft, kest-app-integrate).
---

`kest-devtools` ships three production agent skills packaged directly inside its Python wheel (`kest_devtools/_bundled_skills`).

## Installing Skills into Your Harness

Install verified skill directories (with SHA-256 checksums) into Antigravity, Claude, Cursor, or Codex:

```bash
kest skills install --harness antigravity --dest .
# Other targets: --harness claude | cursor | codex
```

Pass `--force` to overwrite previously installed versions.

## Included Skills

### 1. `kest-ledger-analyze`
Trains coding & SecOps agents to inspect `kest.db` ledgers deterministically using `kest verify` and `kest explain --json`, pinpoint `first_untrusted_entry_id`, identify root `DenialCode` triggers, and surface cross-hop witness mismatches.

### 2. `kest-policy-draft`
Guides agents through drafting least-privilege Cedar 4.15 rules, manifest `tool_registry` classifications, `coi_groups`, and strict `quarantine_schemas`, followed by mandatory validation with `kest manifest verify` and `kest policy check`.

### 3. `kest-app-integrate`
Provides a step-by-step playbook for wrapping FastAPI (`KestMiddleware`), HTTPX (`create_kest_async_client`), LangGraph (`KestToolNode`), and MCP v2 (`wrap_fastmcp_server`) apps with `KestRuntime`, ending with `kest audit static` and `kest audit runtime` verification.
