# GitHub Copilot Instructions — Kest v2

Read and follow [`AGENTS.md`](../AGENTS.md) before making any changes.

- **Toolchain:** All runtimes (`moon`, `uv`, `bun`, `node`, `python`, `rust`) are pinned in `.prototools`. Run commands via `proto` and `moon` (`proto run moon -- run kest-monorepo:validate-workspace`, `proto run moon -- run kest-monorepo:lint-configs`).
- **Immutability:** Do NOT modify anything inside `archived/`.
- **Architecture:** Align all designs and code with [`docs/designs/kest-v2-architecture.md`](../docs/designs/kest-v2-architecture.md) and [`docs/designs/kest-v2-user-journeys.md`](../docs/designs/kest-v2-user-journeys.md). Keep `crates/kest-kernel` sans-IO (no FFI callbacks) and enforce fail-closed verification everywhere.
- **Testing:** Write failing tests before domain code (TDD) and never weaken existing assertions.
- **Docs & Examples Parity:** Any breaking or public change MUST update `examples/`, `website/src/content/`, and `README.md`, and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
