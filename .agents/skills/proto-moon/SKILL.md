---
name: proto-moon
description: >-
  Use this skill when running builds, tests, linters, toolchain updates, or MCP
  queries in Kest v2 using proto and moon v2. Don't use for pure markdown or
  design brainstorming without workspace commands.
metadata:
  internal: "true"
---

# `proto` & `moon` v2 Workflow

All runtimes (`moon`, `uv`, `bun`, `node`, `python`, `rust`) are pinned in [`.prototools`](../../../.prototools) and configured in [`.moon/`](../../../.moon/).

## Standard Commands

1. **Check pinned tools:** `proto status`
2. **List projects and tasks:**
   - `proto run moon -- query projects`
   - `proto run moon -- query tasks`
3. **Run tasks cleanly:**
   - `proto run moon -- run kest-monorepo:toolchain-status`
   - `proto run moon -- run kest-monorepo:validate-workspace`
   - `proto run moon -- run kest-monorepo:lint-configs`
   - `proto run moon -- check --all`
4. **Upgrade toolchain pins:** Edit `.prototools`, run `proto install --yes`, and verify with `proto status` and `proto run moon -- query projects`.
5. **MCP Integration:** `proto mcp` and `proto run moon -- mcp` expose toolchain and project-graph tools to AI harnesses (see [`.agents/mcp_config.example.json`](../../mcp_config.example.json)).

## Verification

Confirm `proto status` reports `"is_installed": true` for every pinned tool and `proto run moon -- run kest-monorepo:validate-workspace` exits `0`.
