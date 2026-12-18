---
trigger: always_on
description: Kest v2 workspace invariants for Windsurf / Devin Desktop.
---

Follow all rules in `AGENTS.md` and `.agents/rules/`.

- Run all tools via `proto` and `moon` (`.prototools`, `.moon/`).
- Never modify `archived/` or introduce `v0.3` globals (`configure()`), `kest.jwt` in baggage, or fail-open deserializers.
- Keep `crates/kest-kernel` pure-data sans-IO and align all design work with `docs/designs/kest-v2-architecture.md`, `docs/designs/kest-v2-user-journeys.md`, and `concepts_brief.md`.
- Breaking or public changes MUST update `examples/`, `website/src/content/`, and `README.md`, and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
