# CLAUDE.md — Claude Code Instructions

Follow all rules and invariants in @AGENTS.md ([`AGENTS.md`](./AGENTS.md)).

## Claude Code Workflow Notes

- **Toolchain:** Run commands through `proto` and `moon` (`proto status`, `proto run moon -- run kest-monorepo:lint-configs`, `proto run moon -- check --all`).
- **EGM Plugin (`.agents/plugins/egm/` v0.2.0):**
  - Install globally with `claude plugin marketplace add google/elephant-goldfish-model && claude plugin install egm@egm`, then `claude plugin enable egm@egm`.
  - Requires **Claude Code `>= 2.1.271`** for `omitClaudeMd` Goldfish isolation (older versions are not verified isolation environments).
  - Run `/egm:egm-brainstorm`, `/egm:egm-draft`, `/egm:egm-review`, and `/egm:egm-resolve` using fresh subagents (`Agent`). EGM skills keep `disable-model-invocation: true`, so do **not** call them via the `Skill` tool—read their `SKILL.md` and follow inline when chaining stages.
  - Keep review stages sequential (parallelize reviewers only within one stage) and write deliverables (`concepts_brief.md`, `design_draft.md`, reports) to the workspace rather than the ephemeral session scratchpad.
- **Read-Only Immutability:** Never edit anything under `archived/v0.3/`.
- **Docs & Examples Parity:** Update `examples/`, `website/src/content/`, and `README.md` alongside any breaking/public change, and run `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
- **Hooks & MCP:** Follow `.agents/mcp_config.example.json` for `proto mcp` / `moon mcp` setup; never commit `.env` files, tokens, or private keys.
