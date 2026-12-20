# FastAPI & HTTPX Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.fastapi`, `kest_runtime.adapters.httpx_transport`, and `examples/fastapi-service/main.py`.

## 1. FastAPI Inbound Middleware (`KestMiddleware`)

Attach `KestMiddleware` at ASGI app startup so every HTTP request binds a `KestSession` (either verified from paired `Kest-Lineage` + `Kest-PoP` headers or resolved from your persistent session store) and translates `KestDeniedError` fail-closed to HTTP `403`:

```python
import json
import kest_kernel
from fastapi import FastAPI
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session

# --- Downstream service (secops-deployer) ---
app = FastAPI()
app.add_middleware(
    KestMiddleware,
    runtime=deployer_rt,
    header_prefix="Kest-",
    # Persist and reuse the same KestSession per caller/conversation across turns:
    session_resolver=lambda scope: lookup_or_create_persistent_session(deployer_rt, scope),
)


@app.post("/work")
async def work() -> dict[str, str]:
    sess = get_current_session()
    assert sess is not None
    async with deployer_rt.guard(sess, "write_incident_note", {"note": "verified"}):
        return {"session_id": sess.session_id, "scope_id": sess.scope_id}


# --- Upstream caller (secops-triage) ---
parent_sess = triage_rt.new_session("sess-fastapi-hop")
lineage_jws = await triage_rt.handoff_out(
    parent_sess, child_scope_id="deploy-scope", subject_agent_id="secops-deployer"
)
body = json.dumps({"action": "note"}).encode("utf-8")
req_sha = kest_kernel.compute_http_request_sha256("POST", "http://testserver", "/work", body)
pop_jws = await triage_rt.identity_verifier.sign_pop(
    "secops-triage", "secops-deployer", triage_rt.ring.current.manifest_digest, req_sha, now_utc
)
# Send with headers={"Kest-Lineage": lineage_jws, "Kest-PoP": pop_jws}
```

### Key Behavioral Guarantees

- **Paired Handoff Headers:** Sending only `Kest-Lineage` or only `Kest-PoP` fails closed (`MANIFEST_POP_FAILED`). Both headers are verified against `compute_http_request_sha256(method, origin, path_query, req_body)`.
- **Opaque `403` Contract:** Any uncaught `KestDeniedError` before response headers start returns HTTP `403` JSON:
  ```json
  {
    "error": "CAPABILITY_UNAVAILABLE",
    "denial_code": "<DenialCode>",
    "entry_id": "<entry_id>",
    "trace_id": "<trace_id>"
  }
  ```
- **Session Context Access:** Route handlers read the bound session via `get_current_session()`.
- **Replay Protection:** Reusing a `Kest-PoP` `jti` fails closed with `TOKEN_ROLLBACK_DETECTED`.

## 2. HTTPX Fail-Closed Egress (`create_kest_async_client`)

Replace raw `httpx.AsyncClient`, `urllib.request`, `requests`, `aiohttp`, `http.client`, and `socket` calls with `create_kest_async_client(runtime)`:

```python
import kest_kernel
from kest_runtime.adapters.httpx_transport import create_kest_async_client

client = create_kest_async_client(runtime)  # follow_redirects=False enforced


async def fetch_external(session, url: str) -> bytes:
    req_sha = kest_kernel.compute_http_request_sha256(
        "GET", "https://api.example.test", "/report", b""
    )
    async with runtime.guard(
        session,
        "http_get",
        {"url": url},
        normalized_request_sha256=req_sha,
    ):
        resp = await client.get(url)
        return resp.content
```

### Key Behavioral Guarantees

- **Request Digest Pinning:** `KestAsyncTransport` recomputes `compute_http_request_sha256(method, origin, path_query, body)` from the outbound `httpx.Request` and rejects any mismatch against `ExecutionPermit.spec.bound_request_sha256` (`EXECUTION_PERMIT_MISSING`).
- **SSRF & DNS Pinning:** Resolves DNS once, rejects loopback (`127.0.0.0/8`, `::1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:*`), and private ranges unless `allow_private_egress == true` on the tool spec. Connects directly via `_PinnedIpNetworkBackend` and forces `follow_redirects=False` (blocks `302` SSRF redirects).
- **Permit Retirement & Size Caps:** Enforces `max_response_bytes` and `max_concurrent_response_buffer_bytes` (`RESPONSE_SIZE_EXCEEDED`). Automatically calls `await permit.inspect_response(body_bytes)` when `permit.is_two_phase` is true (non-two-phase tools commit an empty `b""` outcome on exit unless the caller explicitly invokes `await permit.inspect_response(resp.content)`).
