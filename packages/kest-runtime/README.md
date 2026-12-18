# `kest-runtime`

[![Website - kest.sh](https://img.shields.io/badge/Website-kest.sh-0F766E?logo=astro&logoColor=white)](https://kest.sh)
[![PyPI - kest-runtime](https://img.shields.io/pypi/v/kest-runtime?label=kest-runtime)](https://pypi.org/project/kest-runtime/)
[![Python Versions](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-3776AB?logo=python&logoColor=white)](https://pypi.org/project/kest-runtime/)
[![CI](https://github.com/eterna2/kest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/ci.yml)
[![Security](https://github.com/eterna2/kest/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eterna2/kest/badge)](https://scorecard.dev/viewer/?uri=github.com/eterna2/kest)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12453/badge)](https://www.bestpractices.dev/projects/12453)
[![Coded with Google Antigravity](https://img.shields.io/badge/Coded%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)](https://antigravity.google/)

**Official Website & Docs:** [https://kest.sh](https://kest.sh) · **Pre-Release Gates:** `>= 85%` runtime coverage, `Semgrep`, `CodeQL`, `pip-audit`, `Gitleaks`, SLSA Provenance + PyPI OIDC · **Coded with:** [Google Antigravity](https://antigravity.google/)

Production Python runtime SDK for **Kest v2**, including `KestRuntime`, `SqliteCoalescedStore`, `CoalescedCommitCoordinator`, PoP verification, OpenTelemetry instrumentation, and adapters for FastAPI, HTTPX, LangGraph, and MCP v2 (with zero CLI or dev-tooling dependencies).

For convenience, you can install [`kest`](https://pypi.org/project/kest/) (`pip install kest`) which pulls `kest-runtime` and re-exports its top-level symbols.

- Website: [https://kest.sh](https://kest.sh)
- Documentation: [https://kest.sh/reference/python-sdk/](https://kest.sh/reference/python-sdk/)
- Source: [https://github.com/eterna2/kest](https://github.com/eterna2/kest)
