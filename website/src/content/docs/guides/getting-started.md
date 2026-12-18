---
title: Getting Started
description: Generate local dev keys, load a signed TrustBundle, guard your first Python tool, and verify the SQLite WAL ledger.
---

This guide takes you from zero to a verified, fail-closed Kest integration in Python (`>=3.11,<3.16`).

## 1. Choose & Install Packages

| Package | Install Command | Contents | When to Use It |
| :--- | :--- | :--- | :--- |
| **`kest`** *(recommended)* | `uv add kest` / `pip install kest` | Meta-package pulling `kest-runtime` + `kest-kernel` (zero CLI/dev deps); re-exports `from kest import KestRuntime` | **Default for Python agent services.** Bare `kest` stays lean in production containers; add extras as needed. |
| **`kest-runtime`** | `pip install kest-runtime` | Pure runtime SDK (`kest_runtime`, SQLite WAL store, adapters) with zero CLI or dev-tool dependencies | **Direct minimal SDK dependency** when you prefer explicit package names without meta-package indirection. |
| **`kest-devtools`** | `pip install "kest[cli]"` / `kest-devtools` | `kest` CLI (`dev-keygen`, `verify`, `explain`, `manifest`, `policy check`, `audit`, `skills install`) + 3 bundled skills | **Local dev, CI gates, and oncall forensics.** Omit from production application images. |
| **`kest-kernel`** | *(installed automatically)* | Pure-data Rust/PyO3 `abi3` policy & crypto engine (`CompiledBundle`, `DenialCode`) with zero I/O | **Custom low-level runtimes only** — pulled automatically by `kest` and `kest-runtime`. |

```bash
# Local development & CI (runtime + CLI + skills):
uv add "kest[cli]"

# Production services with adapters (zero CLI/dev dependencies):
pip install "kest[fastapi,mcp,langgraph]"

# Full stack for local dev/sandboxes (includes CLI & dev tools):
pip install "kest[all]"
```

> **Import note:** `from kest import KestRuntime` re-exports all top-level symbols from `kest_runtime`; framework adapters always import from `kest_runtime.adapters.*` (`fastapi`, `httpx_transport`, `langgraph`, `mcp_v2`).

Or if developing directly inside the Kest monorepo:

```bash
proto install --yes
proto run moon -- run kest-py:install kest-runtime:install kest-devtools:install
```

## 2. Generate Local Dev Keys & Sign Starter Bundles

`kest dev-keygen` creates ephemeral `EdDSA` development keys, builds `trust_bundle.json`, and signs unsigned `manifest.json` and `policy.cedar` files from a template directory:

```bash
kest dev-keygen \
  --out .kest-dev \
  --bundle-id dev-local \
  --sign-dir packages/kest-devtools/src/kest_devtools/templates/devsecops
```

Verify the generated bundle offline:

```bash
kest manifest verify \
  --manifest .kest-dev/manifest.jws \
  --policy .kest-dev/policy.jws \
  --trust-bundle .kest-dev/trust_bundle.json \
  --json
```

> **Security note:** Never commit generated `.kest-dev/` private `.pem` keys to Git. Store production signing keys in your KMS/HSM.

## 3. Guard a Tool Call with `KestRuntime`

```python
import asyncio
from pathlib import Path
from kest import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)

async def main() -> None:
    keys = Path(".kest-dev")
    store = SqliteCoalescedStore(Path("kest.db"), synchronous="FULL")
    await store.initialize()

    try:
        runtime = KestRuntime.from_bundle(
            (keys / "trust_bundle.json").read_text(encoding="utf-8"),
            (keys / "manifest.jws").read_text(encoding="utf-8"),
            (keys / "policy.jws").read_text(encoding="utf-8"),
            agent_id="secops-triage",
            workload_signer=SignerConfig(
                kid="workload-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=(keys / "workload_priv.pem").read_text(encoding="utf-8"),
            ),
            ledger_signer=SignerConfig(
                kid="ledger-dev-1",
                alg="EdDSA",
                private_pkcs8_pem=(keys / "ledger_verifier_priv.pem").read_text(encoding="utf-8"),
                issuer_id="kest-dev-local",
            ),
            coordinator=CoalescedCommitCoordinator(store),
        )

        session = runtime.new_session("sess-demo-1")

        try:
            async with runtime.guard(session, "read_logs", {"service": "auth"}) as permit:
                raw_logs = b'{"errors": 0}'
                await permit.inspect_response(raw_logs)
        except KestDeniedError as exc:
            print(f"Blocked by Kest: {exc.code.value} ({exc.llm_message})")
    finally:
        await store.close()

asyncio.run(main())
```

## 4. Verify the Ledger Offline

Inspect the cryptographic chain and session causal summary without network access:

```bash
kest verify --ledger kest.db --trust-bundle .kest-dev/trust_bundle.json --json
kest explain --ledger kest.db --session-id sess-demo-1 --trust-bundle .kest-dev/trust_bundle.json --json
```

## Next Steps

- Understand manifest structure and rotation: [Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/)
- Write least-privilege rules: [Writing Cedar 4.15 Policies](/guides/writing-cedar-policies/)
- Wire web/agent stacks: [Framework Adapters](/guides/framework-adapters/)
