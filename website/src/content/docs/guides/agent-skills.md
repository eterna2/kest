---
title: Bundled Agent Skills
description: Install Kest's three coding agent skills via npx skills (skills.sh) or offline via kest skills install, complete with coding-pattern references.
---

Kest ships three portable coding agent skills packed with source-verified coding-pattern references. Install them into Antigravity, Claude Code, Cursor, Codex, or other supported harnesses so your coding or SecOps agent integrates Kest accurately, drafts least-privilege policies, and triages ledgers using Kest's deterministic CLI commands instead of guessing.

## Method 1: Install via `skills.sh` (`npx skills`)

Use [`skills.sh`](https://skills.sh) to pull the latest public Kest skills straight from GitHub — no local Python installation required:

```bash
# Install all 3 public Kest customer skills directly from the skills subpath:
npx skills add https://github.com/eterna2/kest/tree/main/packages/kest-devtools/skills

# Or select specific skills by name from the repository root:
npx skills add eterna2/kest --skill kest-app-integrate --skill kest-policy-draft --skill kest-ledger-analyze
```

> **Tip:** Targeting `tree/main/packages/kest-devtools/skills` (or passing `--skill`) installs **only** the 3 public customer skills without pulling unrelated repository tooling.

## Method 2: Offline Install via `kest skills install` (`kest[cli]`)

For air-gapped environments, pinned PyPI releases, or CI reproducibility, `kest-devtools` bundles all three skills inside its wheel (`kest_devtools/_bundled_skills`) and writes a `skills-checksums.sha256` manifest:

```bash
kest skills install --harness antigravity --dest .
# Supported harnesses and destination subdirectories under --dest:
#   antigravity -> .agents/skills
#   claude      -> .claude/skills
#   cursor      -> .cursor/skills
#   codex       -> .codex/skills
```

Create `--dest` beforehand (the CLI exits `2` if the directory does not exist), and pass `--force` to overwrite previously installed versions.

## Included Skills & Coding-Pattern References

| Skill | What It Covers | Bundled Reference Files |
| :--- | :--- | :--- |
| **`kest-app-integrate`** | End-to-end Kest v2 integration across Python dispatchers, web APIs, graphs, subagents, MCP servers, and policy rollouts | `references/core-dispatcher-and-approvals.md` (`from kest import ...`, `dispatch_tool`, `guard()`, two-phase scanning, Turn-1 freeze, single-use `approval_jws`)<br/>`references/fastapi-httpx.md` (`KestMiddleware`, `handoff_out`/`sign_pop`, `create_kest_async_client`, SSRF & DNS pinning)<br/>`references/langgraph.md` (`StateGraph` + `Send()`, `KestToolNode`, `Lineage.merge`)<br/>`references/deepagents-and-subagents.md` (`create_deep_agent`, `CompiledSubAgent`, `result_return`, strict `quarantine_schemas`)<br/>`references/mcp-v2.md` (`wrap_fastmcp_server`, `KestMcpClient` with `params=call_args`, `verify_mcp_http_request`)<br/>`references/rollout-and-bundle-ring.md` (Shadow Mode, `SHADOW_WINDOW_EXPIRED`, `reload_bundle`, anti-rollback, `revocation_epoch`) |
| **`kest-policy-draft`** | Authoring unsigned `manifest.json`, narrowed Cedar 4.15 rules, and positive/negative `fixtures.json` tested with `kest policy check` | `references/manifest-and-cedar-patterns.md` (`tool_registry` fields, Cedar 4.15 vocabulary & 4 patterns, 10 forbidden `quarantine_schemas` keywords & bounds, required `fixtures.json` fields, rollout rules)<br/>`references/manifest.v2.schema.json` (bundled Draft 2020-12 JSON Schema synced with `schemas/manifest.v2.schema.json`) |
| **`kest-ledger-analyze`** | Offline 3 AM triage and compliance auditing via `kest verify`, `kest explain`, and CI gate output contracts | `references/forensics-and-ci-patterns.md` (exact JSON contracts for 5 CLI commands, multi-segment `--ledger` / `--allow-archived-prefix`, PostgreSQL/JSONL `--pg-dsn-env`, `--jsonl`, `--witness-pg-dsn-env` requiring `kest[cli,postgres]`, grouped bidirectional `--witness-ledger`, `session_state_complete`, Stage 1B precedence & Approval Override Matrix, `audit static`/`runtime` triage) |

### Typical Developer Workflows

1. **Onboarding an agent repo:** Install `kest-app-integrate` (via `npx skills` or `kest skills install`), then ask your coding agent to wrap your dispatchers, HTTPX/MCP boundaries, and LangGraph/DeepAgents nodes and confirm `kest audit static` + `kest audit runtime` exit `0`.
2. **Tightening a policy change:** Invoke `kest-policy-draft` to add a tool classification or Cedar rule, add positive + negative golden fixtures in `fixtures.json`, and run `kest policy check` before opening a PR.
3. **3 AM incident triage:** Give `kest-ledger-analyze` the session ID plus `trust_bundle.json` and either a read-only `kest.db`, a PostgreSQL verifier DSN (`--pg-dsn-env` / `--witness-pg-dsn-env`, requires `kest[cli,postgres]`), or a JSONL export (`--jsonl`). It runs `kest verify` (+ `--witness-ledger` / `--witness-pg-dsn-env` for multi-service hops) and reconstructs `first_untrusted_entry_id` and `denial_code` with `kest explain --json`.

## Common Pitfalls

- **Installing offline skills without `kest[cli]`:** The `kest skills install` command lives in `kest-devtools`. Ensure `uv add "kest[cli]"` or `pip install kest-devtools` is installed locally (or use `npx skills` above for zero-Python installs).
- **Passing a nonexistent `--dest` directory:** Create the destination repository directory before invoking `kest skills install --dest <DIR>` (otherwise it exits `2`).
- **Skipping `--force` on upgrades:** Existing skill directories won't be overwritten by `kest skills install` unless `--force` is passed.

## Runnable Example & Next Steps

- **Automated `kest skills install` check verifying all 3 skills + `skills-checksums.sha256`:** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Next:** [End-to-End Examples](/guides/examples/)
