# Security Policy

## Supported Versions

Only the current Kest `v2.x` architecture is actively maintained and receives security patches. Legacy `v0.3.x` code (preserved at git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1)) is historical and unsupported.

| Version | Supported |
| :--- | :--- |
| `2.0.x` | :white_check_mark: Active security support |
| `< 2.0.0` (git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1)) | :x: Unsupported / end-of-life |

**CPE Identifier:** `cpe:2.3:a:eterna2:kest:2.0.0:*:*:*:*:*:*:*`

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, report vulnerabilities privately via GitHub Security Advisories:

- **GitHub Private Reporting:** [GitHub Private Vulnerability Reporting](https://github.com/eterna2/kest/security/advisories/new)
- **Email Contact:** [ceilingcat@kest.sh](mailto:ceilingcat@kest.sh)
- **Documentation & Architecture:** [Kest Documentation](https://kest.sh)

When reporting an issue, please include:
1. Affected crate, package, or component (`kest-kernel`, `kest-py`, `kest-runtime`, `kest-devtools`, adapter, or workflow).
2. Minimal reproduction steps, payload/policy/manifest fixture (sanitized of real secrets), or proof-of-concept.
3. Security impact (e.g., policy bypass, Stage 1B invariant evasion, manifest signature spoofing, ledger tampering, privilege escalation).

### Response Targets
- **Initial Acknowledgment:** Within 48 hours
- **Triage & Severity Assessment:** Within 7 days
- **Coordinated Fix & Advisory:** Prioritized by severity (Critical/High targeted within 7–14 days)

---

## Kest v2 Security Architecture Guarantees

Kest is security infrastructure designed with defense-in-depth:

1. **Fail-Closed Default**: Missing manifests, invalid signatures, expired or revoked keys, malformed policies, or corrupted SQLite ledger state halt execution via `KestDeniedError` rather than degrading to permissive behavior.
2. **Non-Bypassable Stage 1B Invariants**: Even if a customer Cedar policy permits a tool call, the Rust kernel unconditionally enforces **Lethal Trifecta**, **Confused Deputy**, and **Chinese Wall** invariants across the full session DAG lineage.
3. **Pure-Data Kernel Isolation**: Cryptographic signature verification (`EdDSA` / `ES256`), RFC 8785 canonicalization, Cedar evaluation, and Merkle proof checks run in `crates/kest-kernel` with zero filesystem, network, or subprocess syscalls.
4. **Tamper-Evident Execution Ledger**: Decision records are persisted in SQLite WAL and hash-chained via parent event hashes (`kest verify`).
5. **Key Hygiene**: `kest dev-keygen` is intended solely for local development and ephemeral test generation. Production deployments should store signing keys in HSM/KMS-backed keystores and distribute only public verification keys inside `TrustBundle` manifests.

---

## Continuous Security Verification

This repository enforces automated security checks in GitHub Actions (`.github/workflows/security.yml`, `.github/workflows/scorecard.yml`, `.github/workflows/release*.yml`):

- **SAST**: Semgrep (language + OWASP + secrets + Actions + custom `.semgrep/kest-security.yml` architectural invariant rules), Ruff `S` (`flake8-bandit`), and GitHub CodeQL (`python`, `rust`, `javascript-typescript`, `actions`).
- **Dependency & License Auditing**: Google OSV-Scanner v2 (`.osv-scanner.toml`), `cargo-audit` (RustSec), `cargo-deny` (`deny.toml`), `pip-audit` (strict locked export), and `bun audit` (`website/`).
- **Fuzzing**: Rust `cargo-fuzz` harness (`crates/kest-kernel/fuzz/`) and Python Hypothesis FFI fuzzing (`crates/kest-py/tests/test_ffi_fuzz_and_memory.py`).
- **Secret Scanning**: Gitleaks across full commit history (`.gitleaks.toml`).
- **Workflow & Supply-Chain Hardening**: Full 40-char commit SHA pinning on all GitHub Actions, `zizmor`, `actionlint`, OpenSSF Scorecard, Syft CycloneDX SBOMs (`sbom-*.cdx.json`), OIDC PyPI Trusted Publishing, GitHub Immutable Releases, and SLSA build provenance attestations (`actions/attest-build-provenance` + `*.intoto.jsonl`).
