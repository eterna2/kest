# Kest v2 Rules for Cline / Roo Code

Follow all rules in `AGENTS.md` and `.agents/rules/`.

1. **Toolchain:** Use `proto` and `moon` (`proto status`, `proto run moon -- query projects`, `proto run moon -- run kest-monorepo:lint-configs`).
2. **Archived Files:** Never edit anything under `archived/`.
3. **Architecture & Security:** Keep `kest-kernel` sans-IO pure-data, fail closed on all cryptographic/policy/lineage errors, and keep secrets out of logs, baggage, and git-tracked files.
4. **Specs & Reviews:** Reference `docs/designs/kest-v2-architecture.md`, `docs/designs/kest-v2-user-journeys.md`, and `concepts_brief.md`; practice TDD and never weaken test assertions.
5. **Docs & Examples Parity:** Any breaking or public change MUST update `examples/`, `website/src/content/`, and `README.md`, and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
