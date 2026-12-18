# CLAUDE.md — Claude Code Instructions

Follow all rules and invariants in [`AGENTS.md`](./AGENTS.md).

## Claude Code Workflow Notes

- **Toolchain:** Run commands through `proto` and `moon` (`proto status`, `proto run moon -- run kest-monorepo:lint-configs`, `proto run moon -- check --all`).
- **EGM Plugin:** The Elephant-Goldfish Model (`v0.2.0`) is bundled in `.agents/plugins/egm/` (or install globally with `claude plugin marketplace add google/elephant-goldfish-model && claude plugin install egm@egm`). Run `/egm:egm-brainstorm`, `/egm:egm-draft`, `/egm:egm-review`, and `/egm:egm-resolve` using fresh subagents (`Agent`).
- **Read-Only Immutability:** Never edit anything under `archived/v0.3/`.
- **Docs & Examples Parity:** Update `examples/`, `website/src/content/`, and `README.md` alongside any breaking/public change, and run `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
- **Hooks & MCP:** Follow `.agents/mcp_config.example.json` for `proto mcp` / `moon mcp` setup; never commit `.env` files, tokens, or private keys.
