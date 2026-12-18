# Kest v2 (`kest`)

Top-level Python distribution for the **Kest v2** enterprise contextual policy, taint lineage, and cryptographic audit runtime for AI agents.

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
