# Kest

**Pure-Rust Runtime Security & Cryptographic Lineage for AI Agents**

[![Website - kest.sh](https://img.shields.io/badge/Website-kest.sh-0F766E?logo=astro&logoColor=white)](https://kest.sh)
[![PyPI - kest](https://img.shields.io/pypi/v/kest?label=kest)](https://pypi.org/project/kest/)
[![PyPI - kest-kernel](https://img.shields.io/pypi/v/kest-kernel?label=kest-kernel)](https://pypi.org/project/kest-kernel/)
[![PyPI - kest-runtime](https://img.shields.io/pypi/v/kest-runtime?label=kest-runtime)](https://pypi.org/project/kest-runtime/)
[![PyPI - kest-devtools](https://img.shields.io/pypi/v/kest-devtools?label=kest-devtools)](https://pypi.org/project/kest-devtools/)
[![Python Versions](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-3776AB?logo=python&logoColor=white)](https://pypi.org/project/kest/)
[![License](https://img.shields.io/badge/License-PolyForm%20Shield%201.0.0-4B5563)](LICENSE)

[![CI](https://github.com/eterna2/kest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/ci.yml)
[![Security](https://github.com/eterna2/kest/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/security.yml)
[![BDD Tests](https://img.shields.io/badge/BDD%20Tests-32%20scenarios-16A34A)](tests/bdd/)
[![kest-kernel coverage](https://img.shields.io/badge/kest--kernel%20cov-%E2%89%A590%25%20CI%20gate-16A34A)](.github/workflows/ci.yml)
[![kest-runtime coverage](https://img.shields.io/badge/kest--runtime%20cov-%E2%89%A585%25%20CI%20gate-16A34A)](.github/workflows/ci.yml)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eterna2/kest/badge)](https://scorecard.dev/viewer/?uri=github.com/eterna2/kest)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12453/badge)](https://www.bestpractices.dev/projects/12453)
[![Semgrep SAST](https://img.shields.io/badge/SAST-Semgrep-2DD4BF?logo=semgrep&logoColor=white)](.github/workflows/security.yml)
[![CodeQL](https://img.shields.io/badge/SAST-CodeQL-2563EB?logo=github&logoColor=white)](.github/workflows/security.yml)
[![Supply Chain](https://img.shields.io/badge/Supply%20Chain-cargo--audit%20%7C%20cargo--deny%20%7C%20pip--audit%20%7C%20bun%20audit-0EA5E9)](.github/workflows/security.yml)
[![Gitleaks](https://img.shields.io/badge/Secrets-Gitleaks-F59E0B)](.github/workflows/security.yml)
[![Actions Lint](https://img.shields.io/badge/Workflows-actionlint%20%7C%20zizmor-7C3AED)](.github/workflows/security.yml)
[![Release Provenance](https://img.shields.io/badge/Release-SLSA%20%2B%20PyPI%20OIDC-059669)](.github/workflows/release.yml)
[![Coded with Google Antigravity](https://img.shields.io/badge/Coded%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)](https://antigravity.google/)

- **Official Website, Docs, Examples & Engineering Blog:** [https://kest.sh](https://kest.sh)
- **PyPI Packages (`v2.0.0`, Python 3.11–3.15):** [`kest`](https://pypi.org/project/kest/) · [`kest-kernel`](https://pypi.org/project/kest-kernel/) · [`kest-runtime`](https://pypi.org/project/kest-runtime/) · [`kest-devtools`](https://pypi.org/project/kest-devtools/)
- **Verification & Pre-Release CI/CD Gates:** `32` end-to-end BDD scenarios (`tests/bdd/`), `>= 90%` Rust kernel line coverage gate, `>= 85%` Python runtime coverage gate, OpenSSF Scorecard & Best Practices (`#12453`), `Semgrep`, `CodeQL`, `cargo-audit`, `cargo-deny`, `pip-audit`, `bun audit`, `Gitleaks`, `actionlint`, `zizmor`, and SLSA Build Provenance + PyPI OIDC Trusted Publishing.
- **Coding Agent:** Built and audited with [Google Antigravity](https://antigravity.google/).

Kest (`v2.0.0`) is an embedded, fail-closed security kernel and tamper-evident audit SDK for Python AI agents. It combines **Stage 1A cryptographic/protocol verification**, **Stage 1B non-bypassable architectural invariants** (Session Lock, Manifest Ceilings, Chinese Wall, Confused Deputy, Lethal Trifecta, subagent quarantine), **Stage 2 Cedar 4.15 policy evaluation**, **cryptographically signed Agent Manifests** (`EdDSA` / `ES256`), and **hash-chained Merkle DAG execution ledgers** backed by SQLite WAL.

> Legacy `v0.3.x` code, docs, and assets remain preserved read-only under [`archived/v0.3/`](archived/v0.3/).

---

## Architecture

```text
  Signed manifest.jws + policy.jws (EdDSA / ES256) + trust_bundle.json
                                     │
                                     ▼
                         ┌───────────────────────┐
                         │      KestRuntime      │  (packages/kest-runtime)
                         │  Coalesced SQLite WAL │  FastAPI / HTTPX /
                         │  Lineage & Permits    │  LangGraph / MCP v2
                         └───────────┬───────────┘
                                     │  PyO3 abi3-py311 FFI (zero-I/O, sub-ms)
                                     ▼
                         ┌───────────────────────────┐
                         │        kest-kernel        │  (crates/kest-kernel)
                         │ Stage 1A: Crypto/Protocol │
                         │ Stage 1B: Hard Invariants │
                         │ Stage 2: Org Cedar 4.15   │
                         │ RFC 8785 + Merkle DAG     │
                         └───────────────────────────┘
                                     │
                                     ▼
                   Tamper-Evident SQLite WAL Ledger (`kest.db`)
                     └── kest verify / kest explain / kest audit
```

### Core Guarantees

1. **Signed Agent Manifests & Proof-of-Possession (`EdDSA` / `ES256`)** — Every agent ID, tool classification, egress/mutation ceiling, COI group, quarantine schema, and subagent depth limit is declared in a signed manifest (`manifest.jws`) verified against a pinned `TrustBundle` (`trust_bundle.json`) with epoch rollback protection (`BUNDLE_ROLLBACK_DETECTED`) and revocation epochs.
2. **Three-Stage Fail-Closed Kernel (`crates/kest-kernel`)**:
   - **Stage 1A (Protocol & Crypto Gate)** — Verifies JCS canonical payloads, `EdDSA`/`ES256` signatures, `±60s` clock skew, expiry, epoch/token anti-rollback, single-use approvals, and closed `QuarantineSchema` subsets.
   - **Stage 1B (Hard Non-Bypassable Invariants)** — Kernel-enforced invariants evaluated on every call in fixed precedence **before** Cedar (even human approval JWS tokens cannot override Stage 1B via `APPROVAL_CANNOT_OVERRIDE_INVARIANT`):
     - **Lethal Trifecta Guard (`LETHAL_TRIFECTA_BLOCK`)** — Blocks any session mixing untrusted external input, sensitive data, and external egress.
     - **Confused Deputy Guard (`CONFUSED_DEPUTY_BLOCK`)** — Prevents untrusted session provenance from triggering privileged mutations (`mutation_class == "privileged_mutation"`).
     - **Chinese Wall (`CHINESE_WALL_CONFLICT`)** — Locks mutually exclusive tenant/client zones (`coi_groups`) across the entire session lineage and post-response payloads (`POST_RESPONSE_ZONE_VIOLATION`).
     - **Subagent Quarantine & Attenuation (`UPWARD_TAINT_REJECTED`, `UNSAFE_QUARANTINE_SCHEMA`, `MANIFEST_CEILING_EXCEEDED`)** — Enforces strictly narrowed child bounds and schema-validated quarantined returns (`result_return`).
   - **Stage 2 (Org Cedar 4.15)** — Declarative org `permit`/`forbid` rules over principals (`Kest::Agent::"..."`), actions (`ToolCall`, `HandoffOut`), resources (`Kest::Tool::"..."`, `Kest::Agent::"..."`), and live session lineage context.
3. **Pure-Rust, Zero-I/O Kernel** — Pure data transformation and crypto verification exposed via PyO3 `abi3-py311` (`crates/kest-py`), guaranteeing sub-millisecond evaluation SLOs with zero network or filesystem syscalls inside `kest-kernel`.
4. **Tamper-Evident SQLite WAL Merkle DAG Ledger** — Every decision and subagent handoff is canonicalized with RFC 8785 JCS (`canonicalize_jcs`), JWS-signed, and hash-chained for offline single-ledger and peer-witness verification (`kest verify`).

---

## Monorepo Layout

| Path | Role |
| :--- | :--- |
| [`crates/kest-kernel/`](crates/kest-kernel/) | Pure-data Rust kernel: Cedar 4.15 evaluator, Stage 1B invariants, Ed25519/ES256 crypto, RFC 8785 canonicalizer, Merkle DAG verifier (`>= 90%` coverage). |
| [`crates/kest-py/`](crates/kest-py/) | PyO3 `abi3-py311` native Python bindings (`kest-kernel` wheel) with GIL release. |
| [`packages/kest/`](packages/kest/) | Top-level PyPI meta-package (`pip install kest` / `kest[cli]`, re-exporting `kest_runtime`). |
| [`packages/kest-runtime/`](packages/kest-runtime/) | Pure Python SDK (`KestRuntime`, `SqliteCoalescedStore`, `ExecutionPermit`, `KestDeniedError`), and adapters for `FastAPI`, `HTTPX`, `LangGraph`, `MCP v2`. |
| [`packages/kest-devtools/`](packages/kest-devtools/) | `kest` developer CLI, offline verifier/explainer, static & runtime app auditors, and 3 bundled customer skills. |
| [`examples/`](examples/) | 7 runnable offline scenarios: 5 focused `main.py` demos (`minimal-quickstart`, `fastapi-service`, `langgraph-fanout`, `mcp-server`, `shadow-to-enforce-rollout`) and 2 E2E suites ([`research-agent`](examples/research-agent/), [`devsecops-agent`](examples/devsecops-agent/)). |
| [`tests/bdd/`](tests/bdd/) | 30 Outside-In BDD scenarios covering `UJ-DEV`, `UJ-SEC`, `UJ-RES`, `UJ-OPS`, `UJ-AUD`, and Milestone-2 skills (`UJ-M2`). |
| [`website/`](website/) | Astro + Starlight documentation portal, API reference, and Engineering Blog targeting [`https://kest.sh`](https://kest.sh). |
| [`archived/v0.3/`](archived/v0.3/) | Read-only archive of legacy Kest `v0.3.x`. |

---

## Packages & When to Use Them

Kest publishes **4 separate Python distributions** so production services stay lightweight (`crates/kest-kernel` and `packages/kest-runtime` never pull CLI or testing libraries) while developer machines and CI pipelines get full offline auditing tooling:

| Package | Install Command | Contents & Entry Point | When to Use It |
| :--- | :--- | :--- | :--- |
| **`kest`** *(recommended)* | `pip install kest` / `uv add kest` | Meta-package pulling `kest-runtime` (`kest-kernel` included) with zero CLI/dev deps; re-exports `from kest import KestRuntime` | **Default entry point for Python apps.** Use bare `kest` in production containers, or opt into extras below. |
| **`kest-runtime`** | `pip install kest-runtime` | Production backend SDK (`KestRuntime`, `SqliteCoalescedStore`, `KestDeniedError`, `kest_runtime.adapters.*`) with zero CLI/dev deps | **Strict minimal production services** that want explicit runtime package naming without meta-package indirection. |
| **`kest-devtools`** | `pip install kest-devtools` *(or `pip install "kest[cli]"`) * | Developer CLI (`kest verify`, `explain`, `manifest`, `policy check`, `audit static`, `audit runtime`, `dev-keygen`, `skills install`) + 3 bundled customer skills | **Developer workstations, security/oncall triage, and CI pipelines.** Keep out of production runtime images. |
| **`kest-kernel`** | `pip install kest-kernel` *(pulled automatically)* | Compiled pure-data Rust/PyO3 `abi3-py311` wheel (`CompiledBundle`, `DenialCode`, JCS/Ed25519/ES256, Cedar 4.15, Merkle verifier) with zero I/O | **Custom low-level runtimes only** — pulled automatically by `kest` and `kest-runtime`. |

**Optional Extras on `kest`:**
- `pip install "kest[fastapi]"`, `"kest[mcp]"`, `"kest[langgraph]"` — framework boundary adapters (pull `kest-runtime[fastapi|mcp|langgraph]`).
- `pip install "kest[cli]"` (alias `"kest[devtools]"`) — adds `kest-devtools` CLI and bundled agent skills.
- `pip install "kest[all]"` — full stack (runtime + all framework adapters + CLI).

> Framework adapters always import from `kest_runtime.adapters.*` (e.g., `from kest_runtime.adapters.fastapi import KestMiddleware`); top-level runtime types re-export from both `kest` and `kest_runtime`.

---

## Quickstart (15 Minutes Locally)

Kest pins its entire toolchain (`rust`, `python`, `uv`, `node`, `bun`, `moon`) via [proto](https://moonrepo.dev/proto) in `.prototools`.

### 1. Install Kest (PyPI) or Monorepo Toolchain

```bash
# End-user installation via PyPI
uv add "kest[cli]"
# Or lean runtime-only: pip install kest
```

Or run from the pinned monorepo toolchain:

```bash
proto install --yes
proto run moon -- ci
```

Run the 30 Outside-In BDD scenarios directly:

```bash
proto run uv -- run pytest tests/bdd -v
```

### 2. Protect a Python Tool with `KestRuntime`

```python
from pathlib import Path
from kest import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)

store = SqliteCoalescedStore(Path("kest.db"), synchronous="FULL")
await store.initialize()

runtime = KestRuntime.from_bundle(
    Path(".kest-dev/trust_bundle.json").read_text(encoding="utf-8"),
    Path(".kest-dev/manifest.jws").read_text(encoding="utf-8"),
    Path(".kest-dev/policy.jws").read_text(encoding="utf-8"),
    agent_id="secops-triage",
    workload_signer=SignerConfig(
        kid="workload-dev-1",
        alg="EdDSA",
        private_pkcs8_pem=Path(".kest-dev/workload_priv.pem").read_text(encoding="utf-8"),
    ),
    ledger_signer=SignerConfig(
        kid="ledger-dev-1",
        alg="EdDSA",
        private_pkcs8_pem=Path(".kest-dev/ledger_verifier_priv.pem").read_text(encoding="utf-8"),
        issuer_id="kest-dev-local",
    ),
    coordinator=CoalescedCommitCoordinator(store),
)

session = runtime.new_session("sess-001")
async with runtime.guard(session, "read_logs", {"service": "billing-api"}) as permit:
    # Tool runs only while an active ExecutionPermit is issued and bound
    result = b'{"status":"ok"}'
    await permit.inspect_response(result)
```

### 3. Framework Adapters (`packages/kest-runtime`)

- **FastAPI / ASGI** (`kest_runtime.adapters.fastapi`): `KestMiddleware`, `get_current_session`
- **HTTPX** (`kest_runtime.adapters.httpx_transport`): `KestAsyncTransport`, `create_kest_async_client` (pinned DNS resolution + private/metadata IP SSRF & 302 redirect blocking)
- **LangGraph** (`kest_runtime.adapters.langgraph`): `KestToolNode`, `LineageState`, `Lineage.merge`
- **MCP v2** (`kest_runtime.adapters.mcp_v2`): `wrap_fastmcp_server`, `KestMcpClient`, `verify_mcp_http_request`

### 4. Developer CLI & Self-Dogfooding Audits (`kest-devtools`)

```bash
# Generate local EdDSA dev keys, TrustBundle, and sign unsigned manifest/policy templates
proto run uv -- run kest dev-keygen --out .kest-dev --bundle-id dev-local --sign-dir packages/kest-devtools/src/kest_devtools/templates/devsecops

# Verify a signed AgentManifest (and optional Cedar policy JWS) offline
proto run uv -- run kest manifest verify --manifest .kest-dev/manifest.jws --policy .kest-dev/policy.jws --trust-bundle .kest-dev/trust_bundle.json --json

# Compare base vs candidate policy/manifest bundles against golden security fixtures
proto run uv -- run kest policy check --base ./base --candidate ./candidate --fixtures ./fixtures.json --trust-bundle .kest-dev/trust_bundle.json --json

# Verify ledger JWS signatures, per-session Merkle DAGs, and optional peer witness ledgers offline
proto run uv -- run kest verify --ledger kest.db --trust-bundle .kest-dev/trust_bundle.json --json

# Explain allow/deny decisions and causal lineage for a session
proto run uv -- run kest explain --ledger kest.db --session-id sess-001 --trust-bundle .kest-dev/trust_bundle.json --json

# Audit an application statically (unwrapped tools / banned raw egress) and dynamically with pytest tripwire
proto run uv -- run kest audit static --target examples/devsecops-agent --manifest .kest-dev/manifest.jws --policy .kest-dev/policy.jws --trust-bundle .kest-dev/trust_bundle.json --json
proto run uv -- run kest audit runtime tests/bdd/test_uj_dev_m1.py -v
```

### 5. Run the Examples

Browse all 7 runnable offline examples in [`examples/README.md`](examples/README.md) (rendered live at <https://kest.sh/examples/overview/>):

```bash
# Focused single-topic examples
proto run uv -- run python examples/minimal-quickstart/main.py
proto run uv -- run python examples/fastapi-service/main.py
proto run uv -- run python examples/langgraph-fanout/main.py
proto run uv -- run python examples/mcp-server/main.py
proto run uv -- run python examples/shadow-to-enforce-rollout/main.py

# Full-stack enterprise E2E suites
proto run uv -- run python examples/research-agent/run_e2e.py
proto run uv -- run python examples/devsecops-agent/run_e2e.py
```

---

## Bundled Agent Skills (`packages/kest-devtools/skills/`)

`kest-devtools` bundles three portable customer skills inside the wheel (`kest_devtools/_bundled_skills`), installable with `kest skills install --harness <antigravity|claude|cursor|codex> --dest <DIR>`:

- **`kest-ledger-analyze`** — Inspect `kest.db` ledgers, run `kest verify`, reconstruct session causal summaries (`kest explain`), and trace cross-hop violations.
- **`kest-policy-draft`** — Author least-privilege Cedar 4.15 policies and manifest zones/quarantine schemas, and test regressions with `kest policy check`.
- **`kest-app-integrate`** — Wire FastAPI, HTTPX, LangGraph, or MCP v2 applications with `KestRuntime`, and verify zero bypasses via `kest audit static` & `kest audit runtime`.

---

## Documentation & Community

- Portal & API Reference: <https://kest.sh> (source in [`website/`](website/))
- Architecture Specification: [`docs/designs/kest-v2-architecture.md`](docs/designs/kest-v2-architecture.md)
- Enterprise User Journeys: [`docs/designs/kest-v2-user-journeys.md`](docs/designs/kest-v2-user-journeys.md)
- Contributing Guide: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Security Policy: [`SECURITY.md`](SECURITY.md)
- Release History: [`CHANGELOG.md`](CHANGELOG.md)
