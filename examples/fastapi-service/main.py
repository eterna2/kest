from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

import httpx
import kest_kernel
from fastapi import FastAPI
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
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "devsecops"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        keys_dir = tmp_path / "keys"
        keygen = run_dev_keygen(out_dir=keys_dir, bundle_id="fastapi-example", sign_dir=tpl_dir)
        now = [min(int(keygen["not_after"]) - 10_000, 1_800_000_000)]

        triage_store = SqliteCoalescedStore(tmp_path / "triage.db", synchronous="FULL")
        deployer_store = SqliteCoalescedStore(tmp_path / "deployer.db", synchronous="FULL")
        await triage_store.initialize()
        await deployer_store.initialize()

        def _make_runtime(agent_id: str, store: SqliteCoalescedStore) -> KestRuntime:
            return KestRuntime.from_bundle(
                (keys_dir / "trust_bundle.json").read_text(encoding="utf-8"),
                (keys_dir / "manifest.jws").read_text(encoding="utf-8"),
                (keys_dir / "policy.jws").read_text(encoding="utf-8"),
                agent_id=agent_id,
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
                clock=lambda: now[0],
            )

        try:
            triage_rt = _make_runtime("secops-triage", triage_store)
            deployer_rt = _make_runtime("secops-deployer", deployer_store)

            app = FastAPI()
            app.add_middleware(KestMiddleware, runtime=deployer_rt)

            @app.get("/health")
            async def health() -> dict[str, str]:
                return {"status": "ok"}

            @app.post("/work")
            async def work() -> dict[str, Any]:
                sess = get_current_session()
                assert sess is not None
                async with deployer_rt.guard(sess, "write_incident_note", {"note": "verified"}):
                    pass
                return {"session_id": sess.session_id, "scope_id": sess.scope_id}

            @app.post("/guarded-deny")
            async def guarded_deny() -> dict[str, str]:
                sess = deployer_rt.new_session("sess-fastapi-deny")
                async with deployer_rt.guard(sess, "unclassified_tool", {}):
                    pass
                return {"status": "unreachable"}

            transport = httpx.ASGITransport(app=app)

            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                # 1. Public health check
                h = await client.get("/health")
                assert h.status_code == 200

                # 2. Cross-service handoff with Kest-Lineage + Kest-PoP headers
                parent_sess = triage_rt.new_session("sess-fastapi-hop")
                lineage_jws = await triage_rt.handoff_out(
                    parent_sess,
                    child_scope_id="deploy-scope",
                    subject_agent_id="secops-deployer",
                )
                body = json.dumps({"action": "note"}).encode("utf-8")
                req_sha = kest_kernel.compute_http_request_sha256(
                    "POST", "http://testserver", "/work", body
                )
                pop_jws = await triage_rt.identity_verifier.sign_pop(
                    "secops-triage",
                    "secops-deployer",
                    triage_rt.ring.current.manifest_digest,
                    req_sha,
                    now[0],
                )
                ok = await client.post(
                    "/work",
                    content=body,
                    headers={"Kest-Lineage": lineage_jws, "Kest-PoP": pop_jws},
                )
                assert ok.status_code == 200
                assert ok.json()["session_id"] == "sess-fastapi-hop"
                assert ok.json()["scope_id"] == "deploy-scope"

                # 3. Denied guarded call translates cleanly into HTTP 403 JSON
                now[0] += 1
                denied = await client.post("/guarded-deny")
                assert denied.status_code == 403
                assert denied.json()["error"] == "CAPABILITY_UNAVAILABLE"
                assert denied.json()["denial_code"] == "TOOL_UNCLASSIFIED"
        finally:
            await triage_store.close()
            await deployer_store.close()

    print("FastAPI service example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
