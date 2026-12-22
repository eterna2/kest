---
title: HTTPX SSRF-Safe Egress
description: Block cloud metadata (IMDS) SSRF, DNS rebinding, private IPs, HTTP 302 redirects, and oversized responses using create_kest_async_client and KestAsyncTransport.
---

Outbound HTTP is one of the highest-risk surfaces for AI agents: a prompt-injected URL can pivot into a cloud Instance Metadata Service (`IMDS`, `169.254.169.254`) via Server-Side Request Forgery (`SSRF`), internal private IPv4 blocks (RFC1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), or an open `302` redirect. Kest replaces raw `httpx.AsyncClient` with `create_kest_async_client(runtime)` backed by `KestAsyncTransport`.

## What It Enforces

- **Active permit required (`EXECUTION_PERMIT_MISSING`):** Every request fails closed unless sent inside an active `async with runtime.guard(..., normalized_request_sha256=req_sha)` block whose digest matches the canonical HTTP request. Only **one** outbound HTTP dispatch is allowed per `runtime.guard(...)` block because the permit retires in `finally:` immediately after dispatch.
- **Pinned-IP DNS resolution (blocks DNS rebinding):** Resolves hostnames once, validates every IP via `is_ip_allowed(...)`, and connects TCP directly to `resolved_ips[0]` while preserving TLS Server Name Indication (`SNI`) and the `Host` header.
- **Unconditional SSRF blocklist:** Always rejects loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified (`0.0.0.0/8`, IPv6 `::` / `::/128`), reserved, Carrier-Grade NAT (`CGNAT`, `100.64.0.0/10`), and IPv4-mapped IPv6 (`::ffff:*`). Non-global/private ranges (such as RFC1918 and IPv6 unique local `fc00::/7`) are also blocked unless the tool sets `"allow_private_egress": true` in `manifest.json`.
- **Redirect defense:** `create_kest_async_client` forces `follow_redirects=False` so an allowed public host cannot `302`-redirect the agent to `169.254.169.254`.
- **Response budget & auto-inspection:** Streams responses with a hard byte cap (`max_response_bytes`, default `1_048_576` = 1 MiB) and a runtime-wide buffer cap (`max_concurrent_response_buffer_bytes`, default `33_554_432` = 32 MiB), raising `DenialCode.RESPONSE_SIZE_EXCEEDED` on overflow. When `permit.is_two_phase` is true, `KestAsyncTransport` automatically calls `await permit.inspect_response(body_bytes)` (`httpx_transport.py:308-310`) — **never** call `permit.inspect_response(...)` manually for `two_phase` HTTP tools, because a second call fails closed with `EXECUTION_PERMIT_MISSING` (non-two-phase tools commit an empty `b""` outcome on exit unless you explicitly call `await permit.inspect_response(resp.content)`).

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
| `inner_transport` | Optional custom/mock `httpx.AsyncBaseTransport` for offline tests (e.g., `httpx.ASGITransport`). Still runs `self._resolver(host, port)` and `is_ip_allowed(...)` (bypassing only `_PinnedIpNetworkBackend`), so offline tests must also pass a mock `resolver=`. |
| `resolver` | Optional async `(host, port) -> Sequence[str]` DNS resolver override (defaults to `default_resolver`). |
| `**kwargs` | Forwarded to `httpx.AsyncClient` — `transport` is replaced and `follow_redirects` is forced to `False`. |

Instantiate `KestAsyncTransport` directly only when you need custom `httpx.AsyncClient` lifecycle control (see the [Adapters API Reference](/reference/adapters/)).

## Realistic Usage (Allowed, Unpermitted SSRF & `302` Redirect)

```python
import kest_kernel
from kest import KestDeniedError, DenialCode
from kest_runtime.adapters.httpx_transport import create_kest_async_client

# `runtime` and `session` come from your app setup; see `examples/snippets/`
# or `examples/end-to-end/devsecops-agent/app.py`.
async with create_kest_async_client(runtime) as http_client:
    # 1. ALLOWED: canonical digest binds method, origin, path+query, and body to the permit
    url = "https://runbooks.example.test/sev1.md"
    req_sha = kest_kernel.compute_http_request_sha256(
        "GET", "https://runbooks.example.test", "/sev1.md", b""
    )

    async with runtime.guard(
        session,
        "read_runbook",
        {"url": url},
        normalized_request_sha256=req_sha,
    ):
        resp = await http_client.get(url)
        body = resp.text  # 200 OK; if upstream returns 302, it is NOT followed

    # 2. BLOCKED: BOTH unguarded calls and guarded SSRF-blocked calls targeting
    # 169.254.169.254 raise DenialCode.EXECUTION_PERMIT_MISSING before any socket opens.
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
- **Passing `json=` instead of pre-serialized `content=body_bytes`:** For `POST` JSON requests, serialize once (`body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")`), hash `body_bytes`, and pass `content=body_bytes` (not `json=payload`) so the wire bytes match `compute_http_request_sha256`. Also note Kest normalizes `scheme` and `host` to lowercase, strips default `:80` (`http`) and `:443` (`https`) ports, and drops an empty trailing `?`.
- **Query string mismatch:** Pass `"/search?q=acme"` (path + query) into `compute_http_request_sha256`, matching the exact request URL.
- **Expecting `httpx` to follow redirects:** `follow_redirects=False` is mandatory. Handle `3xx` responses explicitly in code and re-guard any new target URL as its own call.
- **Leaving raw `httpx.AsyncClient` imports:** `kest audit static` blocks `httpx.AsyncClient`, `httpx.AsyncHTTPTransport`, `httpx.Client`, `httpx.HTTPTransport`, top-level `httpx.*` helpers (`httpx.get`, `httpx.post`, `httpx.request`, etc.), `requests`, `urllib`, `urllib3`, `aiohttp`, `httpcore`, `websockets`, and raw `socket` (`TID251`).

## Runnable Examples & Next Steps

- **IMDS SSRF block + `302` redirect unfollowed:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Lethal Trifecta outbound POST blocking:** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Two-phase response zone inspection:** [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/)
- **Next:** [FastAPI Services & PoP Handoff](/guides/fastapi-services/)
