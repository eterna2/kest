from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from kest_devtools.keygen import (
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    WORKLOAD_DEV_KID,
    run_dev_keygen,
)
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState


async def read_public_feed(q: str) -> str:
    return f"feed:{q}"


async def write_internal_draft(title: str) -> str:
    return f"draft:{title}"


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "research"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        keys_dir = tmp_path / "keys"
        keygen = run_dev_keygen(out_dir=keys_dir, bundle_id="langgraph-fanout", sign_dir=tpl_dir)
        now = min(int(keygen["not_after"]) - 10_000, 1_800_000_000)

        store = SqliteCoalescedStore(tmp_path / "langgraph.db", synchronous="FULL")
        await store.initialize()
        try:
            runtime = KestRuntime.from_bundle(
                (keys_dir / "trust_bundle.json").read_text(encoding="utf-8"),
                (keys_dir / "manifest.jws").read_text(encoding="utf-8"),
                (keys_dir / "policy.jws").read_text(encoding="utf-8"),
                agent_id="research-lead",
                workload_signer=SignerConfig(
                    kid=WORKLOAD_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "workload_priv.pem").read_text(encoding="utf-8"),
                ),
                ledger_signer=SignerConfig(
                    kid=LEDGER_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "ledger_verifier_priv.pem").read_text(
                        encoding="utf-8"
                    ),
                    issuer_id=LEDGER_DEV_ISSUER_ID,
                ),
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now,
            )

            # 1. Parallel KestToolNode execution with isolated per-branch ExecutionPermits
            tool_node = KestToolNode(runtime, tools=[read_public_feed, write_internal_draft])
            session = runtime.new_session("sess-langgraph-001")
            out = await tool_node.ainvoke(
                {
                    "tool_calls": [
                        {"name": "read_public_feed", "args": {"q": "macro"}},
                        {"name": "write_internal_draft", "args": {"title": "Summary"}},
                    ]
                },
                session=session,
            )
            assert out["tool_results"] == ["feed:macro", "draft:Summary"]
        finally:
            await store.close()

    # 2. Benign Send() branch state reduction deduplicates taints safely
    left = LineageState(
        session_id="sess-langgraph-001",
        scope_id="root",
        coi_locks={"clients": "Client_A"},
        taints=["sensitive_data"],
        state_version=1,
        is_locked=False,
    )
    right_ok = LineageState(
        session_id="sess-langgraph-001",
        scope_id="root",
        coi_locks={"clients": "Client_A"},
        taints=["untrusted_input", "sensitive_data"],
        state_version=2,
        is_locked=False,
    )
    merged_ok = Lineage.merge(left, right_ok)
    assert merged_ok["is_locked"] is False
    assert merged_ok["taints"] == ["sensitive_data", "untrusted_input"]

    # 3. Conflicting Chinese Wall Send() branches lock merged state fail-closed
    right_conflict = LineageState(
        session_id="sess-langgraph-001",
        scope_id="root",
        coi_locks={"clients": "Client_B"},
        taints=[],
        state_version=3,
        is_locked=False,
    )
    merged_locked = Lineage.merge(left, right_conflict)
    assert merged_locked["is_locked"] is True

    print("LangGraph fan-out example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
