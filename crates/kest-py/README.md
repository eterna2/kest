# `kest-kernel`

[![Website - kest.sh](https://img.shields.io/badge/Website-kest.sh-0F766E?logo=astro&logoColor=white)](https://kest.sh)
[![PyPI - kest-kernel](https://img.shields.io/pypi/v/kest-kernel?label=kest-kernel)](https://pypi.org/project/kest-kernel/)
[![Python Versions](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-3776AB?logo=python&logoColor=white)](https://pypi.org/project/kest-kernel/)
[![CI](https://github.com/eterna2/kest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/ci.yml)
[![Security](https://github.com/eterna2/kest/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/eterna2/kest/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eterna2/kest/badge)](https://scorecard.dev/viewer/?uri=github.com/eterna2/kest)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12453/badge)](https://www.bestpractices.dev/projects/12453)
[![Coded with Google Antigravity](https://img.shields.io/badge/Coded%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)](https://antigravity.google/)

**Official Website & Docs:** [https://kest.sh](https://kest.sh) · **Pre-Release Gates:** `>= 90%` Rust line coverage, zero-I/O audit, `cargo-audit`, `cargo-deny`, `CodeQL`, SLSA Provenance + PyPI OIDC · **Coded with:** [Google Antigravity](https://antigravity.google/)

Pure-data Rust cryptographic, RFC 8785 JCS canonicalization, Stage 1B invariant (`Lethal Trifecta`, `Confused Deputy`, `Chinese Wall`, `QuarantineSchema`), Stage 2 Cedar 4.15 policy evaluation, and Merkle DAG verification kernel compiled for Python (`>=3.11,<3.16`) via PyO3 `abi3`.

Most application developers should install the top-level [`kest`](https://pypi.org/project/kest/) package (`pip install kest`), which installs `kest-runtime` and `kest-kernel`.

- Website: [https://kest.sh](https://kest.sh)
- Documentation: [https://kest.sh/reference/rust-kernel-ffi/](https://kest.sh/reference/rust-kernel-ffi/)
- Source: [https://github.com/eterna2/kest](https://github.com/eterna2/kest)
