---
title: FastAPI Services & PoP Handoff
description: Protect FastAPI and ASGI microservices with KestMiddleware, verify paired Kest-Lineage and Kest-PoP headers, and return opaque HTTP 403 CAPABILITY_UNAVAILABLE responses.
---

When an orchestrator agent calls a downstream FastAPI / Asynchronous Server Gateway Interface (`ASGI`) service, the downstream service must **verify cryptographic lineage and Proof-of-Possession (`PoP`)** JSON Web Signature (`JWS`) tokens before running any route handler — otherwise a compromised caller could launder untrusted taints or spoof another agent's identity.

## Exact API Signature

From `packages/kest-runtime/src/kest_runtime/adapters/fastapi.py`:

```python
class KestMiddleware:
    def __init__(
        self,
        app: Any,
        *,
        runtime: Any,
        header_prefix: str = "Kest-",
        session_resolver: Callable[[dict[str, Any]], KestSession] | None = None,
    ) -> None: ...

def get_current_session() -> KestSession | None: ...
```

| Parameter | Default | Purpose |
| :--- | :--- | :--- |
| `app` | *(required)* | FastAPI or any ASGI app. |
| `runtime` | *(required)* | Downstream service's `KestRuntime` (e.g., `agent_id="secops-deployer"`). |
| `header_prefix` | `"Kest-"` | Prefix for `<prefix>lineage` and `<prefix>pop` headers (case-insensitive). |
| `session_resolver` | `None` | Optional fallback callback `scope -> KestSession` when no lineage/PoP headers are present. **Warning:** If omitted, headerless requests do **not** fail closed with `403` — `runtime.new_session()` creates a fresh **root** session with the downstream service's full local charter. |

> **Internal-only mutating routes:** Leaving `session_resolver=None` lets an unauthenticated caller without `Kest-Lineage`/`Kest-PoP` headers run under a fresh root session. On non-health routes, supply a `session_resolver` that raises `KestDeniedError(DenialCode.MANIFEST_POP_FAILED, ...)` when headers are absent, or verify caller lineage explicitly inside the handler.

## How `KestMiddleware` Handles Every Request

1. **Non-HTTP scopes** (e.g., lifespan): passed straight through.
2. **Unpaired header check:** Providing only `Kest-Lineage` *or* only `Kest-PoP` immediately returns HTTP `403` with `MANIFEST_POP_FAILED`. Pre-runtime header validation errors emit `entry_id == ""` and `trace_id == "0" * 32`.
3. **Paired header verification:** Reads and replays the request body, computes canonical `kest_kernel.compute_http_request_sha256(method, origin, path_query, body)`, and calls `await runtime.handoff_in(target_aud=runtime.agent_id, request_sha256=req_sha, lineage_jws=lineage_jws, pop_jws=pop_jws)`.
4. **Session binding:** Binds the resulting `KestSession` to a `ContextVar` readable inside route handlers via `get_current_session()`.
5. **Opaque denial translation:** Any `KestDeniedError` raised *before* the HTTP response starts is automatically converted into HTTP `403` JSON:
   ```json
   {
     "error": "CAPABILITY_UNAVAILABLE",
     "denial_code": "TOOL_UNCLASSIFIED",
     "entry_id": "ent-...",
     "trace_id": "..."
   }
   ```

## Realistic Caller + Downstream Walkthrough

```python
import json
import httpx
import kest_kernel
from fastapi import FastAPI
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session

# `deployer_rt`, `triage_rt`, and `now_utc` come from runtime setup;
# see `examples/snippets/fastapi-service/main.py` for the complete runnable script.

# --- Downstream service (secops-deployer) ---
app = FastAPI()
app.add_middleware(KestMiddleware, runtime=deployer_rt)

@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}

@app.post("/work")
async def work() -> dict[str, str]:
    sess = get_current_session()
    assert sess is not None
    async with deployer_rt.guard(sess, "write_incident_note", {"note": "verified"}):
        return {"session_id": sess.session_id, "scope_id": sess.scope_id}

@app.post("/guarded-deny")
async def guarded_deny() -> dict[str, str]:
    # Use the middleware-bound session (or deployer_rt.new_session() with no fixed ID)
    # rather than a hardcoded session ID that would collide on repeated requests.
    sess = get_current_session() or deployer_rt.new_session()
    # Raises KestDeniedError(TOOL_UNCLASSIFIED) -> middleware returns HTTP 403 CAPABILITY_UNAVAILABLE
    async with deployer_rt.guard(sess, "unclassified_tool", {}):
        return {"status": "unreachable"}

# --- Upstream caller (secops-triage) ---
async def call_work() -> httpx.Response:
    parent_sess = triage_rt.new_session("sess-fastapi-hop")
    lineage_jws = await triage_rt.handoff_out(
        parent_sess,
        child_scope_id="deploy-scope",
        subject_agent_id="secops-deployer",
    )
    body = json.dumps({"action": "note"}).encode("utf-8")
    req_sha = kest_kernel.compute_http_request_sha256("POST", "http://testserver", "/work", body)
    assert triage_rt.identity_verifier is not None
    pop_jws = await triage_rt.identity_verifier.sign_pop(
        "secops-triage",
        "secops-deployer",
        parent_sess.pinned_manifest_digest or triage_rt.ring.current.manifest_digest,
        req_sha,
        now_utc,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        return await client.post(
            "/work",
            content=body,
            headers={"Kest-Lineage": lineage_jws, "Kest-PoP": pop_jws},
        )
```

## Production Multi-Replica Deployment

For horizontally scaled FastAPI services (`Deployment`, Cloud Run, ECS), back `KestRuntime` with `PostgresCoalescedStore` instead of local SQLite so every replica shares `consumed_jtis` (preventing cross-pod `Kest-PoP` and `approval_jti` replay), taints, Chinese Wall locks, and `epoch_watermarks`. Note that `PostgresCoalescedStore` partitions state by `agent_id`. Keep `/livez` DB-free and wire `/readyz` to `await store.check_readiness()`. See [Choosing a Store](/guides/choosing-a-store/) and [PostgreSQL Stateless Deployments](/guides/postgres-deployments/).

## Common Pitfalls

- **Omitting `session_resolver` on internal routes:** Without `session_resolver`, requests missing both `Kest-Lineage` and `Kest-PoP` silently receive a fresh root session (`runtime.new_session()`) with full local charter permissions instead of HTTP `403`. Reject headerless calls in `session_resolver` for any non-health endpoint.
- **Proxy rewriting `Host`, method, path, or body:** `KestMiddleware` builds `origin` from `scope["scheme"]` + `Host` header (missing `Host` defaults to `"localhost"`; invalid `Host` headers containing userinfo, path, query, or fragment fail with `MANIFEST_POP_FAILED`), `path_query` from `scope["path"]` + `scope["query_string"]`, and also hashes the uppercased `method` and exact request body bytes in `compute_http_request_sha256`. Any mismatch causes `handoff_in` to fail with `MANIFEST_POP_FAILED`.
- **Re-using a `Kest-PoP` header:** Each PoP JWS carries a single-use JWT ID (`jti`); replays fail closed with `TOKEN_ROLLBACK_DETECTED`.
- **Streaming responses after headers start:** Once `http.response.start` is sent, `KestMiddleware` re-raises `KestDeniedError` instead of attempting a second HTTP `403`. Guard all tools *before* streaming starts.

## Runnable Examples & Next Steps

- **Full runnable FastAPI + PoP handoff example:** [FastAPI Service & PoP Handoff](/examples/fastapi-service/)
- **Production cross-service handoff with witness verification:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Multi-replica PostgreSQL deployment:** [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)
- **Next:** [LangGraph & DeepAgents](/guides/langgraph-and-deepagents/)
