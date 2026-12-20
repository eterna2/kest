---
trigger: model_decision
description: OpenSSF Scorecard, OpenSSF Best Practices (#12453), supply-chain hardening, and governance/security documentation maintenance rules.
---

# OpenSSF Best Practices & Supply-Chain Hygiene

- **No `security.md` Basename Collisions:** NEVER create another file named `security.md` (case-insensitive) anywhere in the repository. `ossf/scorecard`'s `isMatchingPath` falls back to matching `path.Base()` and stops on the first alphabetical hit, shadowing root [`SECURITY.md`](../../SECURITY.md). Keep security policy exclusively in root [`SECURITY.md`](../../SECURITY.md); verify with `git ls-files --cached --others --exclude-standard | Select-String -Pattern "security\.md" -CaseSensitive:$false` (must return only `SECURITY.md`).
- **GitHub Actions Supply-Chain Hygiene:**
  - Pin every `uses:` reference in `.github/workflows/*.yml` to a full 40-character commit SHA with a version comment (e.g., `# v7.0.1`).
  - Declare top-level `permissions: {}` and grant minimal job-level permissions only.
  - Never combine `pull_request_target` with PR checkouts or interpolate untrusted `${{ github.event.* }}` values directly inside shell scripts.
  - Validate workflow changes with `actionlint` and `zizmor`.
- **Zero Security or Coverage Regressions & Tracked Suppressions:**
  - Never weaken, bypass, or disable CI/Security gates (`Semgrep`, `CodeQL`, `OSV-Scanner`, `cargo-audit`, `cargo-deny`, `pip-audit`, `bun audit`, `Gitleaks`, `Ruff S`, `>= 90%` Rust kernel coverage, `>= 85%` Python runtime coverage, the Outside-In BDD suites, or the PostgreSQL 14/17 + PgBouncer Transaction Mode gates).
  - Every suppression added to `.osv-scanner.toml` or `deny.toml` MUST cite a concrete rationale and an open GitHub tracking issue (e.g., `#133` for `RUSTSEC-2026-0543`).
  - Whenever editing `crates/kest-kernel/fuzz/`, verify compilation with `cargo check --manifest-path crates/kest-kernel/fuzz/Cargo.toml` and delete any generated `crates/kest-kernel/fuzz/Cargo.lock` before committing.
- **Release Integrity & Provenance:** Every release MUST update workspace versions (`Cargo.toml`, `crates/kest-py/Cargo.toml`, `crates/kest-py/pyproject.toml`, `packages/kest/pyproject.toml`, `packages/kest/src/kest/__init__.py`, `packages/kest/tests/test_kest_meta.py`, `packages/kest-runtime/pyproject.toml`, `packages/kest-runtime/src/kest_runtime/otel.py`, `packages/kest-devtools/pyproject.toml`, root `pyproject.toml`, `website/package.json`), lockfiles (`Cargo.lock`, `uv.lock`), [`CHANGELOG.md`](../../CHANGELOG.md), and [`SECURITY.md`](../../SECURITY.md) (CPE identifier + supported versions), while preserving PyPI OIDC Trusted Publishing, `actions/attest-build-provenance` (`*.intoto.jsonl`), Syft CycloneDX SBOMs (`sbom-*.cdx.json`), `SHA256SUMS-*.txt`, and immutable GitHub Releases.
- **Mandatory Governance & Security Doc Synchronization:**
  - Changes to threat model, Stage 1B invariants, `DenialCode`, crypto/signer roles, SSRF/MCP boundaries, or security controls MUST update [`docs/security/assurance-case.md`](../../docs/security/assurance-case.md) and [`SECURITY.md`](../../SECURITY.md) in the same PR.
  - Changes to release verification steps, supported version matrix, or vulnerability reporting workflow MUST update [`SECURITY.md`](../../SECURITY.md) and [`CHANGELOG.md`](../../CHANGELOG.md).
  - Changes to maintainer roles, decision-making process, contribution/DCO standards, or PR/CI gates MUST update [`GOVERNANCE.md`](../../GOVERNANCE.md), [`CONTRIBUTING.md`](../../CONTRIBUTING.md), and [`CODE_OF_CONDUCT.md`](../../CODE_OF_CONDUCT.md) as applicable.
  - Major milestone completion, scope/non-goal changes, or quarterly rollover MUST update [`ROADMAP.md`](../../ROADMAP.md) so it always covers at least the next 12 months plus explicit non-goals.
- **OpenSSF Best Practices (`#12453`) Honesty:** When merged changes satisfy or affect criteria on `https://www.bestpractices.dev/en/projects/12453`, update (or remind the maintainer to update) `#12453` using verifiable `main` URLs only. Never mark a criterion `Met` without factual evidence.
