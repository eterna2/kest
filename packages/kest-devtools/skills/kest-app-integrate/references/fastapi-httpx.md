# FastAPI & HTTPX Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.fastapi` and `kest_runtime.adapters.httpx_transport`.

## 1. FastAPI Inbound Middleware (`KestMiddleware`)

Attach `KestMiddleware` at ASGI app startup so every HTTP request binds a `KestSession` (either verified from paired `Kest-Lineage` + `Kest-PoP` headers or resolved from your persistent session store) and translates `KestDeniedError` fail-closed to HTTP `403`:

```python
from fastapi import FastAPI
from kest_runtime import KestRuntime
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session

app = FastAPI()
app.add_middleware(
    KestMiddleware,
    runtime=runtime,
    header_prefix="Kest-",
    # Persist and reuse the same KestSession per caller/conversation across turns:
    session_resolver=lambda scope: lookup_or_create_persistent_session(runtime, scope),
)
```

### Key Behavioral Guarantees

- **Paired Handoff Headers:** Sending only `Kest-Lineage` or only `Kest-PoP` fails closed (`MANIFEST_POP_FAILED`). Both headers are verified against `compute_http_request_sha256(method, origin, path_query, req_body)`.
- **Opaque `403` Contract:** Any uncaught `KestDeniedError` returns status `403` with JSON:
  ```json
  {
    "error": "CAPABILITY_UNAVAILABLE",
    "denial_code": "<DenialCode>",
    "entry_id": "<entry_id>",
    "trace_id": "<trace_id>"
  }
  ```
- **Session Context Access:** Tool handlers executing within the request read the bound session via `get_current_session()`.

## 2. HTTPX Fail-Closed Egress (`create_kest_async_client`)

Replace raw `httpx.AsyncClient`, `urllib.request`, `requests`, `aiohttp`, `http.client`, and `socket` calls with `create_kest_async_client(runtime)`:

```python
import kest_kernel
from kest_runtime.adapters.httpx_transport import create_kest_async_client

client = create_kest_async_client(runtime)  # follow_redirects=False by default

async def fetch_external(session, url: str) -> bytes:
    req_sha = kest_kernel.compute_http_request_sha256("GET", "https://api.example.test", "/report", b"")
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
- **SSRF & DNS Pinning:** Resolves DNS once, rejects loopback (`127.0.0.0/8`), link-local/metadata (`169.254.0.0/16`), `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), and private ranges unless `allow_private_egress == true` on the tool spec, connects directly via `_PinnedIpNetworkBackend` using isolated public/private pools, and blocks `3xx` auto-redirects (`follow_redirects=False`).
- **Permit Retirement & Size Caps:** Retires the single-dispatch `ExecutionPermit` before returning and enforces both per-tool `max_response_bytes` and runtime `max_concurrent_response_buffer_bytes` (`RESPONSE_SIZE_EXCEEDED`).
