# Runnable Examples & Sync Pipeline Reference

## 1. Anatomy of an Offline Example (`examples/<slug>/`)

Every example must run **100% offline** with zero network calls or external API keys, and include a `moon.yml` (modeled on `examples/minimal-quickstart/moon.yml`) defining `install`, `test`, `lint` (`ruff check`), `format` (`ruff format --check`), and `typecheck` (`mypy --config-file ../../pyproject.toml`).

Guidelines:
- Prefer importing runtime classes from the top-level meta-package (`from kest import KestRuntime, DenialCode, KestDeniedError, ...`) and adapters from `kest_runtime.adapters.*`.
- Put all generated keys, SQLite ledgers, fixture copies, and `--inventory` / `--out` artifacts inside `tempfile.TemporaryDirectory()` so running examples never leaves stray files (like `kest-inventory.json`) in the repo.
- Assert **both** allowed behavior and specific `DenialCode` denials (`TOOL_UNCLASSIFIED`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`, `MCP_HEADER_BODY_MISMATCH`, etc.).
- Note on `mypy --strict` + LangGraph: pass the full graph state dict in `Send(...)` when typing `StateGraph` nodes directly.
- Note on `run_dev_keygen`: private key filenames written to `--out` are `workload_priv.pem`, `manifest_signer_priv.pem`, `policy_signer_priv.pem`, `approval_signer_priv.pem`, and `ledger_verifier_priv.pem`.

## 2. How `website/scripts/sync-docs.mjs` Works

`bun run sync:docs` (Moon task `website:sync-docs`) runs automatically before `dev`, `build`, and `typecheck`. It overwrites these generated files — **never edit them directly**:

| Source File | Generated Website File |
| :--- | :--- |
| `docs/designs/kest-v2-architecture.md` | `website/src/content/docs/architecture/specification.md` |
| `docs/designs/kest-v2-user-journeys.md` | `website/src/content/docs/architecture/user-journeys.md` |
| `CHANGELOG.md` | `website/src/content/docs/architecture/changelog.md` |
| `examples/README.md` | `website/src/content/docs/examples/overview.md` |
| `examples/<slug>/*.py` | `website/src/content/docs/examples/<slug>.md` |

## 3. Exact 7-Place Checklist When Adding or Renaming an Example

1. `examples/<slug>/main.py` (or `run_e2e.py`) + `examples/<slug>/moon.yml`
2. `examples/README.md` (catalog table row + run command)
3. `moon.yml` (`verify-release-docs-and-examples` `deps` + summary count string)
4. `website/scripts/sync-docs.mjs` (`INTERNAL_MAP`, `EXAMPLE_PAGES`, **and** `SYNC_TARGETS` overview `description` count!)
5. `website/astro.config.mjs` (Starlight `Examples` sidebar group)
6. `website/src/content/docs/guides/examples.md` (goal-based example table + count)
7. `website/src/pages/index.astro` (CTA button count) and `README.md` (nav bar, examples bullet, monorepo table) + `.agents/rules/testing.md`

After updating all 7 places, run:
```text
proto run moon -- run <slug>:lint <slug>:format <slug>:typecheck <slug>:test website:sync-docs website:typecheck website:build website:verify-links
```
Check `git status -s` to confirm no stray output files remain.
