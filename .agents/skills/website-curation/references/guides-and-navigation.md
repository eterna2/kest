# Developer Guides & Navigation Reference

## 1. Standard 5-Part Developer Guide Structure

Every page under `website/src/content/docs/guides/*.md` should teach realistic developer usage (not toy single-call demos) using this structure:

1. **When to Use / Problem Solved:** 1 short intro paragraph explaining the real failure mode or integration boundary.
2. **Exact Inputs / API / Config Table:** Copy parameter names, types, defaults, and CLI flags verbatim from source (`runtime.py`, `adapters/*.py`, `cli.py`, `crates/kest-kernel/src/types.rs`).
3. **Realistic Code Walkthrough (Positive + Negative):** Show both allowed and blocked paths using realistic patterns (e.g., `TOOLS` + central `dispatch_tool` choke point returning `exc.llm_message == "CAPABILITY_UNAVAILABLE"` to the LLM while keeping `exc.code` for ops logs).
4. **Common Pitfalls / Failure Modes:** Concrete mistakes developers actually hit (e.g., passing `params={"name": ..., "arguments": ...}` instead of `params=call_args` to `KestMcpClient`, forgetting `skills_dest.mkdir()` before `kest skills install`, or forgetting to reset `ContextVar` in `finally`).
5. **Runnable Example, Engineering Deep Dive & Next Steps:** Link directly to `/examples/<slug>/`, relevant `/blog/<slug>/` articles, and the next guide page.

## 2. Starlight Sidebar Taxonomy (`website/astro.config.mjs`)

Keep the sidebar organized into 5 top-level groups:

- **`Developer Guides`**
  - `Core Workflow`: `1. Getting Started` → `2. Guarding Tools & Responses` → `3. Signed Manifests & TrustBundles` → `4. Writing Cedar 4.15 Policies` → `5. Stage 1B Invariants & Approvals`
  - `Integrations & Multi-Agent`: `Framework Adapters Overview`, `HTTPX SSRF-Safe Egress`, `FastAPI Services & PoP Handoff`, `LangGraph & DeepAgents`, `FastMCP & MCP v2`, `Subagents & Quarantined Returns`
  - `Production, CI & Operations`: `Shadow Mode, Rollout & Revocation`, `Auditing, CI Gates & Forensics`, `Bundled Agent Skills`, `End-to-End Examples`
- **`Examples`**: `Examples Overview` + every runnable example under `examples/`
- **`API Reference`**: `Python SDK`, `Framework Adapters`, `Rust Kernel FFI`, `Denial Codes (30 Variants)`, `kest CLI Reference`
- **`Architecture & Assurance`**: synced `overview`, `specification`, `user-journeys`, `changelog`
- **`Engineering Blog`** (`collapsed: true`): `All Articles` (`/blog/`) + every post under `website/src/content/blog/`

## 3. Header Split (`/` & `/blog/*` vs. Starlight Docs)

- **Editorial pages (`/`, `/blog/`, `/blog/*`)** use `website/src/components/SiteHeader.astro` (`Overview`, `Guides`, `Examples`, `API Reference`, `Architecture`, `Blog`).
- **Starlight docs pages (`/guides/*`, `/examples/*`, `/reference/*`, `/architecture/*`)** inject a matching `Blog` link via `website/src/components/StarlightSocialIcons.astro`, registered under `components.SocialIcons` in `website/astro.config.mjs`.

## 4. Anchor & Link Hygiene (`verify-dist-links.mjs`)

`website/scripts/verify-dist-links.mjs` scans every generated `*.html` file in `website/dist/` and fails on:

- Empty `href`, protocol-relative `//`, leaked relative paths (`./`, `../`, `archived/`), or disallowed schemes.
- Any broken internal route (`/guides/.../`, `/examples/.../`, `/blog/.../`) or broken `#fragment` ID.
- **Preserve stable anchors:** Keep existing heading slugs like `/guides/stage-1b-invariants/#3-lethal-trifecta-lethal_trifecta_block` (referenced by `website/src/pages/index.astro`). If a heading order differs from runtime evaluation order, state the exact runtime order in a table and add a brief anchor-stability note.
