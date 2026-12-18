---
trigger: always_on
description: Mandatory proto and moon v2 monorepo execution rules for Kest v2.
---

# Toolchain Rules (`proto` + `moon` v2)

- **Single Version Truth:** All language runtimes and CLI tools are pinned in `.prototools` and configured in `.moon/`.
- **Invoke Via `proto` / `moon`:** Run tasks using `proto run moon -- run <project>:<task>` or `proto run <tool> -- ...` (never unpinned global `python`, `pytest`, `node`, or `cargo`).
- **Workspace Discovery:** Inspect projects and targets via `proto run moon -- query projects` and `proto run moon -- query tasks` before writing ad-hoc commands.
- **Archive Immutability:** Never edit files inside `archived/` or published immutable specs (`archived/v0.3/spec/SPEC-v0.3.0.md`).
