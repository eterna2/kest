# Contributing to Kest

Thank you for helping harden AI agent infrastructure. Kest `v2.x` uses a polyglot **Rust + Python + Astro/Starlight** monorepo orchestrated by [proto](https://moonrepo.dev/proto) and [moon](https://moonrepo.dev/moon).

---

## 1. Prerequisites & Pinned Toolchain

Install `proto` and let it provision every pinned language runtime defined in `.prototools` (`moon`, `uv`, `rust`, `python`, `node`, `bun`):

```bash
proto install --yes
proto status
```

Verify the full local workspace health and CI pipeline:

```bash
proto run moon -- ci
```

---

## 2. Repository Structure

| Path | Responsibility | Constraints |
| :--- | :--- | :--- |
| `crates/kest-kernel/` | Pure-data Rust Cedar 4.15 + Stage 1B invariants + crypto + Merkle DAG verifier | **Zero I/O, zero FFI, zero network.** Enforced by `kest-monorepo:check-kernel-no-io` & Semgrep. Coverage `>= 90%`. |
| `crates/kest-py/` | PyO3 `abi3-py311` Python extension wrapper (`kest-kernel`) | Releases the GIL during heavy cryptographic/policy calls (`test_bindings.py`). |
| `packages/kest/` | Top-level PyPI meta-package (`kest`, `[cli]`, `[all]`) re-exporting `kest_runtime` | Base install pulls `kest-runtime` only (no CLI/dev dependencies); verified by `test_kest_meta.py`. |
| `packages/kest-runtime/` | Python runtime SDK, SQLite WAL & PostgreSQL coalesced stores, OTLP SIEM tailer, FastAPI/HTTPX/LangGraph/MCP v2 adapters | **Zero CLI/dev dependencies.** Fail-closed (`KestDeniedError`). Coverage `>= 85%`. |
| `packages/kest-devtools/` | `kest` CLI, offline ledger audit tools, bundled skills (`skills/` -> `_bundled_skills`) | Skills must validate cleanly via `proto run moon -- run kest-devtools:validate-skills`. |
| `examples/` | 9 runnable offline examples (`minimal-quickstart`, `fastapi-service`, `langgraph-fanout`, `mcp-server`, `shadow-to-enforce-rollout`, `ci-audit-and-policy-check`, `sqlite-ledger-lifecycle`, `research-agent`, `devsecops-agent`) | Must pass `lint`, `format`, `typecheck`, `test`, and `verify-release-docs-and-examples` before release. |
| `tests/bdd/` | Outside-In BDD scenarios across all user journeys (`bdd-m1`, `bdd-m2`, and live PostgreSQL `bdd-pg`) | Zero skipped or deselected tests in CI. |
| `website/` | Astro + Starlight (`kest.sh`) docs portal, API reference & blog | Cross-platform Bun build (`dist/` static export). |
| Git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1) | Historical Kest `v0.3.x` snapshot | Preserved as an immutable git tag (removed from `main`). |

---

## 3. Common Development Commands

```bash
# Rust kernel tests, clippy, formatting, and latency SLO
proto run moon -- run kest-kernel:test kest-kernel:lint kest-kernel:format kest-monorepo:check-kernel-no-io
proto run cargo -- test -p kest-kernel --release --test latency_slo

# PyO3 abi3 bindings & isolated wheel check
proto run moon -- run kest-py:install kest-py:test kest-py:typecheck

# Python SDK, coverage gate (>= 85%), and DevTools
proto run moon -- run kest-runtime:test kest-runtime:lint kest-runtime:typecheck
proto run uv -- run --with pytest-cov pytest packages/kest-runtime/tests --cov=kest_runtime --cov-fail-under=85
proto run moon -- run kest-devtools:test kest-devtools:lint kest-devtools:validate-skills

# Outside-In BDD suites (offline M1 + M2; add bdd-pg when KEST_TEST_PG_DSN is configured)
proto run moon -- run kest-monorepo:bdd-m1 kest-monorepo:bdd-m2

# Documentation website
proto run moon -- run website:install website:typecheck website:build
```

---

## 4. Non-Negotiable Architecture Rules

1. **Pure-Data Kernel**: `crates/kest-kernel` must never depend on `pyo3`, `tokio`, `reqwest`, `rusqlite`, `sqlx`, `hyper`, or use `std::fs`/`std::net`/`std::process`/`std::env`. All I/O belongs in `packages/kest-runtime`.
2. **Fail-Closed Enforcement**: Never swallow `KestDeniedError`, default missing manifests to permissive mode, or construct `ExecutionPermit` outside `packages/kest-runtime/src/kest_runtime/`.
3. **Key Hygiene**: Use `kest dev-keygen` exclusively for ephemeral local development or tests generated at runtime. Never commit real private keys, API tokens, or credentials.
4. **Outside-In TDD**: New capabilities start with user-journey acceptance criteria in `tests/bdd/` and end-to-end verification before claiming completion.

---

## 5. Security & CI Expectations

Every pull request runs:
- Functional, coverage & PostgreSQL 14/17 + PgBouncer Transaction Mode gates in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
- Security scanning in [`.github/workflows/security.yml`](.github/workflows/security.yml):
  - **Semgrep SAST** (`p/python`, `p/rust`, `p/typescript`, `p/owasp-top-ten`, `p/secrets`, `p/github-actions`, and repo-specific invariants in `.semgrep/kest-security.yml`)
  - **CodeQL** (`python`, `rust`, `javascript-typescript`, `actions`)
  - **Supply Chain Audits** (`OSV-Scanner`, `cargo-audit`, `cargo-deny` with `deny.toml`, `pip-audit`, `bun audit`)
  - **Secrets & Workflows** (`gitleaks`, `actionlint`, `zizmor`)

---

## 6. Release & PyPI OIDC Trusted Publishing

Each published PyPI distribution has its own dedicated GitHub Actions release workflow so PyPI Trusted Publisher / Pending Publisher rules map 1:1 to a distinct workflow filename. Every release workflow gates `attest` and `publish-pypi` behind `verify-docs-and-examples` and publishes via GitHub OIDC (`environment: pypi`, `id-token: write`).

1. **GitHub Actions Environment:** Create deployment environment **`pypi`** (optionally require tag/reviewer protection).
2. **PyPI Trusted Publishers (`Owner: eterna2`, `Repository: kest`, `Environment: pypi`):** Register the matching distinct workflow filename on each PyPI project:

| PyPI Package | Workflow Filename | Trigger Tags |
| :--- | :--- | :--- |
| **`kest`** *(existing project)* | `release.yml` | `v*.*.*`, `kest-v*.*.*` |
| **`kest-kernel`** *(pending publisher)* | `release-kest-kernel.yml` | `v*.*.*`, `kest-kernel-v*.*.*` |
| **`kest-runtime`** *(pending publisher)* | `release-kest-runtime.yml` | `v*.*.*`, `kest-runtime-v*.*.*` |
| **`kest-devtools`** *(pending publisher)* | `release-kest-devtools.yml` | `v*.*.*`, `kest-devtools-v*.*.*` |

> **First release tip:** For the initial `v2.0.0` publish, tag packages in dependency order (`kest-kernel-v2.0.0` -> `kest-runtime-v2.0.0` -> `kest-devtools-v2.0.0` -> `kest-v2.0.0`) or publish cleanly once all 4 workflows complete, since `kest-runtime` depends on `kest-kernel` and `kest`/`kest-devtools` depend on `kest-runtime`.

---

## 7. Community Standards, Governance & DCO

- **Code of Conduct:** All contributors must follow [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- **Governance & Roles:** Decision-making, maintainer roles, and co-maintainer nomination criteria are documented in [`GOVERNANCE.md`](GOVERNANCE.md).
- **Roadmap:** Planned milestones and non-goals are tracked in [`ROADMAP.md`](ROADMAP.md).
- **Security Assurance Case:** Threat model, trust boundaries, and weakness mitigations live in [`docs/security/assurance-case.md`](docs/security/assurance-case.md).
- **DCO (Optional):** Contributors are encouraged to sign off commits (`git commit -s`) certifying compliance with the [Developer Certificate of Origin](https://developercertificate.org/).

---

## 8. Pull Request Checklist

- [ ] `proto run moon -- ci` passes cleanly
- [ ] `proto run moon -- run kest-monorepo:bdd-m1 kest-monorepo:bdd-m2` (plus `bdd-pg` when touching PostgreSQL paths) passes with `0` skipped
- [ ] `ruff check`, `ruff format --check`, `mypy`, `cargo fmt --check`, and `cargo clippy --all-targets -- -D warnings` pass
- [ ] Rust kernel line coverage `>= 90%`; Python runtime coverage `>= 85%`
- [ ] Any new CLI flag, adapter, policy rule, or skill is documented in `README.md`, `CHANGELOG.md`, and `website/src/content/`
- [ ] Breaking or public changes update `examples/` & `website/src/content/` and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release
- [ ] GitHub Action workflows (if modified) pin every `uses:` target to a full 40-character commit SHA
