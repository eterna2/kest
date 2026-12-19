# Project Governance

This document defines how Kest makes decisions, manages releases and security
responses, assigns roles and responsibilities, and welcomes new maintainers.

---

## Decision-Making Model

Kest operates under a **maintainer-led lazy-consensus model**:

1. **Routine changes** (bug fixes, documentation, tests, non-breaking
   improvements) are proposed via GitHub Pull Requests against `main`. PRs must
   pass all required CI, coverage, and security gates in
   [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and
   [`.github/workflows/security.yml`](.github/workflows/security.yml) before
   squash-merging.
2. **Design & architecture changes** (new Stage 1B invariants, public SDK API
   changes, Manifest v2 schema revisions, or new framework adapters) begin with
   a GitHub Issue or design proposal referencing
   [`docs/designs/kest-v2-architecture.md`](docs/designs/kest-v2-architecture.md)
   and [`docs/designs/kest-v2-user-journeys.md`](docs/designs/kest-v2-user-journeys.md).
3. **Breaking changes** follow [Semantic Versioning 2.0.0](https://semver.org/)
   and require a major version bump (`v3.0.0`), deprecation notice in
   [`CHANGELOG.md`](CHANGELOG.md), and updated examples and website guides.
4. **Security reports & embargoes** are triaged privately per
   [`SECURITY.md`](SECURITY.md) via GitHub Private Vulnerability Reporting or
   [ceilingcat@kest.sh](mailto:ceilingcat@kest.sh), never on public issue
   threads until a patched release is ready.
5. **Release approval** requires green `CI`, `Security`, `Deploy to GitHub Pages`,
   and release-gate verification (`kest-monorepo:verify-release-docs-and-examples`)
   followed by tagged publication through the OIDC PyPI Trusted Publishing
   workflows (`.github/workflows/release*.yml`), generating CycloneDX SBOMs,
   `SHA256SUMS-*.txt`, SLSA build provenance (`*.intoto.jsonl`), and GitHub
   Immutable Releases.

When disagreements arise on a proposal, participants discuss trade-offs in the
relevant issue or PR thread with security invariants (fail-closed behavior,
pure-data Rust kernel isolation, zero secret leakage) taking precedence. If
consensus is not reached, the Project Lead makes and documents the final
decision with rationale in the issue/PR thread.

---

## Roles and Responsibilities

| Role | Current Holder(s) | Responsibilities & Required Tasks |
| :--- | :--- | :--- |
| **Project Lead / Maintainer** | `@eterna2` | Sets technical direction and roadmap ([`ROADMAP.md`](ROADMAP.md)); reviews and merges PRs; enforces repository architecture rules (`AGENTS.md`, `.agents/rules/security-invariants.md`); enforces [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md); maintains branch rulesets and CI/CD workflows. |
| **Security Responder** | `@eterna2` | Triages private vulnerability reports within 7 days (48-hour initial acknowledgment); coordinates patches, CVEs/GHSAs, and coordinated disclosure per [`SECURITY.md`](SECURITY.md); monitors Dependabot, OSV-Scanner, CodeQL, Semgrep, and OpenSSF Scorecard alerts. |
| **Release Manager** | `@eterna2` | Updates versions and [`CHANGELOG.md`](CHANGELOG.md); cuts release tags (`v*.*.*`); verifies PyPI OIDC Trusted Publishing, CycloneDX SBOMs, SLSA build provenance, and immutable GitHub Release publication; keeps [`kest.sh`](https://kest.sh) docs synchronized. |
| **Contributors** | Open community | Report bugs and feature requests via [GitHub Issues](https://github.com/eterna2/kest/issues); submit PRs adhering to [`CONTRIBUTING.md`](CONTRIBUTING.md); help review documentation, examples, and security invariants; report conduct issues privately to [ceilingcat@kest.sh](mailto:ceilingcat@kest.sh). |

---

## Becoming a Maintainer & Continuity

Kest is currently maintained by `@eterna2`. To expand the project's bus factor
and access continuity, active contributors may be invited (or nominate
themselves via a GitHub Issue) to become a **Co-Maintainer** after demonstrating:

- Multiple accepted, well-tested pull requests aligned with Kest's security and
  sans-IO kernel invariants;
- Constructive participation in issue triage, PR reviews, or documentation;
- Commitment to [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and responsible
  vulnerability handling under [`SECURITY.md`](SECURITY.md).

Co-maintainer permissions are granted with two-factor authentication (2FA)
required, least-privilege scoping, and documented updates to the **Roles and
Responsibilities** table above.
