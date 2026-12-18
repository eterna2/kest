# Kest v2 (`kest`)

[![Website - kest.sh](https://img.shields.io/badge/Website-kest.sh-0F766E?logo=astro&logoColor=white)](https://kest.sh)
[![PyPI - kest](https://img.shields.io/pypi/v/kest?label=kest)](https://pypi.org/project/kest/)
[![Python Versions](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-3776AB?logo=python&logoColor=white)](https://pypi.org/project/kest/)
[![CI](https://github.com/eterna2/kest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/ci.yml)
[![Security](https://github.com/eterna2/kest/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eterna2/kest/badge)](https://scorecard.dev/viewer/?uri=github.com/eterna2/kest)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12453/badge)](https://www.bestpractices.dev/projects/12453)
[![Coded with Google Antigravity](https://img.shields.io/badge/Coded%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)](https://antigravity.google/)

**Give Python AI agents autonomy without unbounded blast radius.**

**Official Website & Docs:** [https://kest.sh](https://kest.sh) · **Source:** [github.com/eterna2/kest](https://github.com/eterna2/kest)

Top-level Python distribution for **Kest v2** — an embedded, fail-closed pure-Rust security kernel and tamper-evident audit SDK for Python AI agents (`FastAPI`, `HTTPX`, `LangGraph`, `DeepAgents`, `FastMCP`). Drop Kest around your tools and subagents to stop prompt-injection data exfiltration (**Lethal Trifecta**), prevent unauthorized privileged actions (**Confused Deputy**), enforce tenant/client isolation (**Chinese Wall**), and prove every decision in an offline-verifiable SQLite WAL Merkle DAG ledger.

Verified in CI across `32` end-to-end BDD scenarios (`>= 90%` Rust kernel coverage, `>= 85%` Python runtime coverage) and gated on `Semgrep`, `CodeQL`, `cargo-audit`, `cargo-deny`, `pip-audit`, `Gitleaks`, `actionlint`, `zizmor`, OpenSSF Scorecard, SLSA Build Provenance, and PyPI OIDC Trusted Publishing. Built with [Google Antigravity](https://antigravity.google/).

## Installation

Install the production runtime (pulls `kest-runtime` and the native Rust/PyO3 `kest-kernel`, with zero CLI/dev dependencies):

```bash
uv add kest
# or: pip install kest
```

Add framework adapters or the `kest` developer CLI as extras:

```bash
pip install "kest[fastapi,mcp,langgraph]"  # framework boundary adapters
pip install "kest[cli]"                    # installs kest-devtools (`kest` CLI + skills)
pip install "kest[all]"                    # runtime + all adapters + CLI
```

## Quick Import

```python
from kest import (
    BundleRing,
    CoalescedCommitCoordinator,
    DenialCode,
    KestDeniedError,
    KestRuntime,
    SqliteCoalescedStore,
)
```

Full documentation, guides, and API references live at [kest.sh](https://kest.sh) and on [GitHub](https://github.com/eterna2/kest).
