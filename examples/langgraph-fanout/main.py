from __future__ import annotations

import asyncio
import operator
import tempfile
from pathlib import Path
from typing import Annotated, Any, TypedDict

from kest import (
    CoalescedCommitCoordinator,
    DenialCode,
    KestDeniedError,
    KestRuntime,
    KestSession,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_devtools.keygen import (
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    WORKLOAD_DEV_KID,
    run_dev_keygen,
)
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send


async def read_public_feed(q: str) -> str:
    return f"feed:{q}"


async def read_client_a_memo(doc: str) -> str:
    return f"memo-a:{doc}"


async def read_client_b_memo(doc: str) -> str:
    return f"memo-b:{doc}"


class ResearchGraphState(TypedDict):
    session_id: str
    coi_zones: list[str]
    lineage: Annotated[LineageState, Lineage.merge]
    branch_outputs: Annotated[list[str], operator.add]


def _make_graph(
    runtime: KestRuntime,
    store: SqliteCoalescedStore,
    session: KestSession,
    now: int,
) -> Any:
    tool_node = KestToolNode(
        runtime,
        tools=[read_public_feed, read_client_a_memo, read_client_b_memo],
    )
    zone_tools = {
        "Client_A": "read_client_a_memo",
        "Client_B": "read_client_b_memo",
    }

    def fan_out(state: ResearchGraphState) -> list[Send]:
        return [
            Send(
                "worker",
                {
                    "session_id": state["session_id"],
                    "coi_zones": [zone],
                    "lineage": state["lineage"],
                    "branch_outputs": [],
                },
            )
            for zone in state["coi_zones"]
        ]

    async def worker(state: ResearchGraphState) -> dict[str, Any]:
        zone = state["coi_zones"][0]
        # Each parallel Send() branch dispatches zone-specific tools through
        # KestToolNode under isolated copy_context() ExecutionPermits.
        out = await tool_node.ainvoke(
            {
                "tool_calls": [
                    {"name": "read_public_feed", "args": {"q": zone}},
                    {"name": zone_tools[zone], "args": {"doc": f"memo-{zone}"}},
                ]
            },
            session=session,
        )
        safe_outputs = [
            item.llm_message if isinstance(item, KestDeniedError) else str(item)
            for item in out["tool_results"]
        ]
        saw_conflict = any(
            isinstance(item, KestDeniedError) and item.code is DenialCode.CHINESE_WALL_CONFLICT
            for item in out["tool_results"]
        )
        snapshot = await store.get_snapshot(session.session_id, session.scope_id, now)
        branch_lineage = LineageState(
            session_id=state["session_id"],
            scope_id=session.scope_id,
            coi_locks=dict(snapshot.coi_locks) if snapshot is not None else {},
            taints=(
                sorted(snapshot.scope_taints.get(session.scope_id, {}).keys())
                if snapshot is not None
                else []
            ),
            state_version=snapshot.state_version if snapshot is not None else 0,
            is_locked=(snapshot.is_locked if snapshot is not None else False) or saw_conflict,
        )
        return {
            "lineage": branch_lineage,
            "branch_outputs": safe_outputs,
        }

    builder = StateGraph(ResearchGraphState)
    builder.add_node("worker", worker)
    builder.add_conditional_edges(START, fan_out, ["worker"])
    builder.add_edge("worker", END)
    return builder.compile()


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

            # 1. Compiled StateGraph + Send() fan-out on the same COI zone stays unlocked
            ok_session = runtime.new_session("sess-langgraph-ok")
            graph_ok = _make_graph(runtime, store, ok_session, now)
            res_ok = await graph_ok.ainvoke(
                {
                    "session_id": "sess-langgraph-ok",
                    "coi_zones": ["Client_A", "Client_A"],
                    "lineage": LineageState(
                        session_id="sess-langgraph-ok",
                        scope_id="root",
                        coi_locks={},
                        taints=[],
                        state_version=0,
                        is_locked=False,
                    ),
                    "branch_outputs": [],
                }
            )
            assert res_ok["lineage"]["is_locked"] is False
            assert res_ok["lineage"]["coi_locks"] == {"clients": "Client_A"}
            assert "sensitive_data" in res_ok["lineage"]["taints"]
            assert "feed:Client_A" in res_ok["branch_outputs"]
            assert "memo-a:memo-Client_A" in res_ok["branch_outputs"]

            # 2. KestToolNode isolates per-branch denials (return_exceptions=True)
            tool_node = KestToolNode(
                runtime,
                tools=[read_public_feed, read_client_a_memo, read_client_b_memo],
            )
            deny_session = runtime.new_session("sess-langgraph-deny")
            mixed = await tool_node.ainvoke(
                {
                    "tool_calls": [
                        {"name": "read_public_feed", "args": {"q": "macro"}},
                        {"name": "merge_pr", "args": {"pr": 42}},
                    ]
                },
                session=deny_session,
            )
            assert mixed["tool_results"][0] == "feed:macro"
            assert isinstance(mixed["tool_results"][1], KestDeniedError)
            assert mixed["tool_results"][1].code is DenialCode.TOOL_UNCLASSIFIED
            assert mixed["tool_results"][1].llm_message == "CAPABILITY_UNAVAILABLE"

            # 3. Conflicting Chinese Wall Send() branches trigger real runtime denial
            conflict_session = runtime.new_session("sess-langgraph-conflict")
            graph_conflict = _make_graph(runtime, store, conflict_session, now)
            res_conflict = await graph_conflict.ainvoke(
                {
                    "session_id": "sess-langgraph-conflict",
                    "coi_zones": ["Client_A", "Client_B"],
                    "lineage": LineageState(
                        session_id="sess-langgraph-conflict",
                        scope_id="root",
                        coi_locks={},
                        taints=[],
                        state_version=0,
                        is_locked=False,
                    ),
                    "branch_outputs": [],
                }
            )
            assert res_conflict["lineage"]["is_locked"] is True
            assert "CAPABILITY_UNAVAILABLE" in res_conflict["branch_outputs"]
            conflict_snap = await store.get_snapshot("sess-langgraph-conflict", "root", now)
            assert conflict_snap is not None
            assert conflict_snap.coi_locks["clients"] in {"Client_A", "Client_B"}
        finally:
            await store.close()

    print("LangGraph fan-out example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
