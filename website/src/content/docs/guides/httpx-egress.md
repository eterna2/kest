---
title: HTTPX SSRF-Safe Egress
description: Block cloud metadata (IMDS) SSRF, DNS rebinding, private IPs, HTTP 302 redirects, and oversized responses using create_kest_async_client and KestAsyncTransport.
---

Outbound HTTP is one of the highest-risk surfaces for AI agents: a prompt-injected URL can pivot into cloud metadata (`169.254.169.254`), internal RFC1918 APIs, or an open `302` redirect. Kest replaces raw `httpx.AsyncClient` with `create_kest_async_client(runtime)` backed by `KestAsyncTransport`.

## What It Enforces

- **Active permit required (`EXECUTION_PERMIT_MISSING`):** Every request fails closed unless sent inside an active `async with runtime.guard(..., normalized_request_sha256=req_sha)` block whose digest matches the canonical HTTP request.
- **Pinned-IP DNS resolution (blocks DNS rebinding):** Resolves hostnames once, validates every IP via `is_ip_allowed(...)`, and connects TCP directly to the validated pinned IP while preserving TLS SNI and the `Host` header.
- **Unconditional SSRF blocklist:** Always rejects loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified (`0.0.0.0/8`), reserved, CGNAT (`100.64.0.0/10`), and IPv4-mapped IPv6 (`::ffff:*`). RFC1918 private IPs are also blocked unless the tool sets `"allow_private_egress": true` in `manifest.json`.
- **Redirect defense:** `create_kest_async_client` forces `follow_redirects=False` so an allowed public host cannot `302`-redirect the agent to `169.254.169.254`.
- **Response budget & inspection:** Streams responses with a hard byte cap (`max_response_bytes`) and automatically calls `await permit.inspect_response(body_bytes)` when `permit.is_two_phase` is true (non-two-phase tools commit an empty `b""` outcome on exit unless the caller explicitly invokes `await permit.inspect_response(resp.content)`).

## Exact API Signature

From `packages/kest-runtime/src/kest_runtime/adapters/httpx_transport.py`:

```python
def create_kest_async_client(
    runtime: Any,
    *,
    inner_transport: httpx.AsyncBaseTransport | None = None,
    resolver: AsyncHostResolver | None = None,
    **kwargs: Any,
) -> httpx.AsyncClient: ...
```

| Parameter | Purpose |
| :--- | :--- |
| `runtime` | Active `KestRuntime` instance (also supplies `max_concurrent_response_buffer_bytes`). |
| `inner_transport` | Optional custom/mock `httpx.AsyncBaseTransport` for offline tests (e.g., `httpx.ASGITransport`). |
| `resolver` | Optional async `(host, port) -> Sequence[str]` DNS resolver override (defaults to `default_resolver`). |
| `**kwargs` | Forwarded to `httpx.AsyncClient` — `transport` is replaced and `follow_redirects` is forced to `False`. |

## Realistic Usage (Allowed, Unpermitted SSRF & `302` Redirect)

```python
import kest_kernel
from kest import KestDeniedError, DenialCode
from kest_runtime.adapters.httpx_transport import create_kest_async_client

http_client = create_kest_async_client(runtime)

# 1. ALLOWED: canonical digest binds method, origin, path+query, and body to the permit
url = "https://runbooks.example.test/sev1.md"
req_sha = kest_kernel.compute_http_request_sha256("GET", "https://runbooks.example.test", "/sev1.md", b"")

async with runtime.guard(
    session,
    "read_runbook",
    {"url": url},
    normalized_request_sha256=req_sha,
):
    resp = await http_client.get(url)
    body = resp.text  # 200 OK; if upstream returns 302, it is NOT followed

# 2. BLOCKED: calling http_client outside runtime.guard() fails closed before any socket opens
try:
    await http_client.get("http://169.254.169.254/latest/meta-data/")
except KestDeniedError as exc:
    assert exc.code is DenialCode.EXECUTION_PERMIT_MISSING
```

### Corresponding Manifest Entry (`tool_registry`)

```json
"read_runbook": {
  "sensitivity": "internal",
  "adds_taints": [],
  "egress_class": "explicit_egress",
  "mutation_class": "none",
  "allow_private_egress": false,
  "max_response_bytes": 4096,
  "zone_mode": { "kind": "none" }
}
```

## Common Pitfalls

- **Omitting `normalized_request_sha256`:** Calling `http_client.get(...)` under a permit that lacks a matching request digest fails closed so a permit for one URL cannot be reused for another.
- **Query string mismatch:** Pass `"/search?q=acme"` (path + query) into `compute_http_request_sha256`, matching the exact request URL.
- **Expecting `httpx` to follow redirects:** `follow_redirects=False` is mandatory. Handle `3xx` responses explicitly in code and re-guard any new target URL as its own call.
- **Leaving raw `httpx.AsyncClient` imports:** `kest audit static` blocks `httpx.AsyncClient`, `httpx.Client`, `requests`, `urllib`, `aiohttp`, `httpcore`, and raw `socket` (`TID251`).

## Runnable Examples & Next Steps

- **IMDS SSRF block + `302` redirect unfollowed:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Lethal Trifecta outbound POST blocking:** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Next:** [FastAPI Services & PoP Handoff](/guides/fastapi-services/)
