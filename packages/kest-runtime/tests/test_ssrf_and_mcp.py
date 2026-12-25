from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
)
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session
from kest_runtime.adapters.httpx_transport import (
    KestAsyncTransport,
    create_kest_async_client,
    is_ip_allowed,
)
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState
from kest_runtime.adapters.mcp_v2 import (
    KestMcpClient,
    strip_kest_meta,
    verify_mcp_http_request,
    wrap_fastmcp_server,
)
from mcp.server.mcpserver import MCPServer

from tests.test_runtime_unit import _make_signed_env


def test_ssrf_ip_blocklist_matrix() -> None:
    assert is_ip_allowed("93.184.216.34", allow_private_egress=False) is True
    assert is_ip_allowed("127.0.0.1", allow_private_egress=True) is False
    assert is_ip_allowed("169.254.169.254", allow_private_egress=True) is False
    assert is_ip_allowed("fe80::1%eth0", allow_private_egress=True) is False
    assert is_ip_allowed("0.0.0.1", allow_private_egress=True) is False
    assert is_ip_allowed("100.64.0.1", allow_private_egress=True) is False
    assert is_ip_allowed("::ffff:127.0.0.1", allow_private_egress=True) is False
    assert is_ip_allowed("10.0.0.5", allow_private_egress=False) is False
    assert is_ip_allowed("10.0.0.5", allow_private_egress=True) is True
    assert is_ip_allowed("not-an-ip", allow_private_egress=True) is False


@pytest.mark.asyncio
async def test_httpx_transport_permit_hash_and_streaming_response_cap() -> None:
    env = _make_signed_env()
    m = dict(env["manifest"])
    m["tool_registry"]["http_get"] = {
        "sensitivity": "public",
        "adds_taints": ["untrusted_input"],
        "egress_class": "implicit_egress",
        "mutation_class": "none",
        "allow_private_egress": False,
        "max_response_bytes": 32,
        "zone_mode": {"kind": "none"},
    }
    m["agents"]["agent-a"]["allowed_tools"].append("http_get")
    m["agents"]["agent-a"]["allowed_egress_classes"].append("implicit_egress")
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m)
    )
    store = InMemoryCoalescedStore()
    rt = KestRuntime.from_bundle(
        str(env["trust"]),
        m_jws,
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        clock=lambda: 1_700_000_000,
    )

    class ChunkedStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks

        async def __aiter__(self) -> AsyncIterator[bytes]:
            for ch in self._chunks:
                yield ch

    class MockTransport(httpx.AsyncBaseTransport):
        def __init__(self, body_chunks: list[bytes]) -> None:
            self._chunks = body_chunks

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=ChunkedStream(self._chunks), request=request)

    async def pub_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    client = create_kest_async_client(
        rt,
        inner_transport=MockTransport([b"1234567890", b"12345678901234567890123"]),
        resolver=pub_resolver,
    )
    # 1. Missing active permit -> EXECUTION_PERMIT_MISSING
    with pytest.raises(KestDeniedError) as exc_noperm:
        await client.get("https://example.com/data")
    assert exc_noperm.value.code == DenialCode.EXECUTION_PERMIT_MISSING

    s = rt.new_session("s-http-1")
    req_sha = kest_kernel.compute_http_request_sha256("GET", "https://example.com", "/data", b"")

    # 2. Request SHA-256 mismatch -> EXECUTION_PERMIT_MISSING
    with pytest.raises(KestDeniedError) as exc_mismatch:
        async with rt.guard(s, "http_get", {"url": "other"}, normalized_request_sha256="0" * 64):
            await client.get("https://example.com/data")
    assert exc_mismatch.value.code == DenialCode.EXECUTION_PERMIT_MISSING

    # 3. Streaming response > max_response_bytes=32 fails mid-stream with RESPONSE_SIZE_EXCEEDED
    with pytest.raises(KestDeniedError) as exc_big:
        async with rt.guard(s, "http_get", {"url": "ok"}, normalized_request_sha256=req_sha):
            await client.get("https://example.com/data")
    assert exc_big.value.code == DenialCode.RESPONSE_SIZE_EXCEEDED
    await client.aclose()

    # 4. TwoPhase + global max_concurrent_response_buffer_bytes check + SSRF block
    rt.max_concurrent_response_buffer_bytes = 5
    small_client = create_kest_async_client(
        rt, inner_transport=MockTransport([b"123456"]), resolver=pub_resolver
    )
    with pytest.raises(KestDeniedError) as exc_global_cap:
        async with rt.guard(s, "http_get", {"url": "ok"}, normalized_request_sha256=req_sha):
            await small_client.get("https://example.com/data")
    assert exc_global_cap.value.code == DenialCode.RESPONSE_SIZE_EXCEEDED
    await small_client.aclose()
    rt.max_concurrent_response_buffer_bytes = 33_554_432

    async def priv_resolver(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    ssrf_client = create_kest_async_client(
        rt, inner_transport=MockTransport([b"ok"]), resolver=priv_resolver
    )
    with pytest.raises(KestDeniedError) as exc_ssrf:
        async with rt.guard(s, "http_get", {"url": "ok"}, normalized_request_sha256=req_sha):
            await ssrf_client.get("https://example.com/data")
    assert exc_ssrf.value.code == DenialCode.EXECUTION_PERMIT_MISSING
    await ssrf_client.aclose()

    # Check KestAsyncTransport default connection pool backend initialization and fail-closed unpinned TCP
    raw_transport = KestAsyncTransport(rt, resolver=pub_resolver)
    assert raw_transport._backend is not None
    with pytest.raises(KestDeniedError) as exc_unpinned:
        await raw_transport._backend.connect_tcp("example.com", 443)
    assert exc_unpinned.value.code == DenialCode.EXECUTION_PERMIT_MISSING
    await raw_transport.aclose()


@pytest.mark.asyncio
async def test_mcp_v2_fastapi_and_langgraph_adapters(tmp_path: Path) -> None:
    env = _make_signed_env()
    m = dict(env["manifest"])
    m["agents"]["agent-a"]["allowed_tools"] = ["read_pub", "crm_a", "send_ext"]
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m)
    )
    store = InMemoryCoalescedStore()
    rt = KestRuntime.from_bundle(
        str(env["trust"]),
        m_jws,
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        clock=lambda: 1_700_000_000,
    )

    # 1. MCP v2 strip_kest_meta & verify_mcp_http_request
    raw_params = {
        "name": "read_pub",
        "arguments": {"q": "hi"},
        "_meta": {"Kest-PoP": "p", "other": 1},
    }
    cleaned = strip_kest_meta(raw_params)
    assert cleaned["_meta"] == {"other": 1}
    assert "_meta" in raw_params and "Kest-PoP" in raw_params["_meta"]

    body_ok = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_pub", "arguments": {"q": "hi"}, "_meta": {"Kest-PoP": "x"}},
        }
    ).encode()
    meth, tgt, hparams, hdrs = verify_mcp_http_request(
        headers={"Mcp-Method": "tools/call", "Mcp-Name": "read_pub"},
        body_bytes=body_ok,
    )
    assert (meth, tgt, hparams) == ("tools/call", "read_pub", {"q": "hi"})
    assert hdrs["kest-pop"] == "x"

    # Non-tools/call MCP method
    body_res = json.dumps(
        {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "file:///a"}}
    ).encode()
    m2, t2, _, _ = verify_mcp_http_request(
        headers={"Mcp-Method": "resources/read"},
        body_bytes=body_res,
    )
    assert (m2, t2) == ("resources/read", "file:///a")

    # wrap_fastmcp_server over real mcp>=2.0 MCPServer
    mcp_srv = MCPServer("test-srv")

    @mcp_srv.tool()
    async def read_pub(q: str) -> str:
        return f"res:{q}"

    wrap_fastmcp_server(mcp_srv, rt, session_getter=lambda: rt.new_session("s-mcp-1"))
    call_res = await mcp_srv.call_tool("read_pub", {"q": "abc"})
    assert "res:abc" in str(call_res)

    # Unwrapped session fails closed with redacted CAPABILITY_UNAVAILABLE (no silent new_session)
    mcp_unwired = MCPServer("test-unwired")

    @mcp_unwired.tool()
    async def read_pub2(q: str) -> str:
        return q

    wrap_fastmcp_server(mcp_unwired, rt)
    denied_res = await mcp_unwired.call_tool("read_pub2", {"q": "abc"})
    assert denied_res.is_error is True  # type: ignore[union-attr]
    assert "CAPABILITY_UNAVAILABLE" in str(denied_res)
    assert "EXECUTION_PERMIT_MISSING" not in str(denied_res)

    # _meta paired Kest-Lineage/Kest-PoP handoff, single _meta token block, read_resource, and two_phase MCP inspection
    m_mcp = dict(m)
    m_mcp["tool_registry"]["file:///a"] = {
        "sensitivity": "public",
        "adds_taints": [],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {"kind": "none"},
    }
    m_mcp["tool_registry"]["crm_search"] = {
        "sensitivity": "sensitive",
        "adds_taints": ["sensitive_data"],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {
            "kind": "two_phase",
            "request_arg_pointer": "/account_id",
            "require_precall_scope": False,
            "pointer": "/records/*/account_id",
            "zone_map": {"a1": "Client_A", "b1": "Client_B"},
        },
    }
    m_mcp["agents"]["agent-a"]["allowed_tools"].extend(["file:///a", "crm_search"])
    m_mcp_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m_mcp)
    )
    rt_mcp = KestRuntime.from_bundle(
        str(env["trust"]),
        m_mcp_jws,
        str(env["p_jws"]),
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        clock=lambda: 1_700_000_000,
    )
    mcp_client_rt = KestMcpClient(rt_mcp, target_aud="agent-a")
    s_meta_parent = rt_mcp.new_session("s-mcp-meta-parent")
    meta_hdrs = await mcp_client_rt.prepare_call_headers(
        s_meta_parent,
        child_scope_id="child-mcp-meta",
        subject_agent_id="agent-a",
        method="tools/call",
        target="read_pub",
        params={"q": "via-meta"},
    )
    mcp_meta_srv = MCPServer("test-meta-srv")

    @mcp_meta_srv.tool(name="read_pub")
    async def read_pub_meta(q: str) -> str:
        return f"meta:{q}"

    @mcp_meta_srv.resource("file:///a")
    async def get_res_a() -> str:
        return "resource-content-a"

    wrap_fastmcp_server(mcp_meta_srv, rt_mcp)
    ok_meta = await mcp_meta_srv.call_tool(
        "read_pub",
        {
            "q": "via-meta",
            "_meta": {"Kest-Lineage": meta_hdrs["Kest-Lineage"], "Kest-PoP": meta_hdrs["Kest-PoP"]},
        },
    )
    assert "meta:via-meta" in str(ok_meta)

    bad_single_meta = await mcp_meta_srv.call_tool(
        "read_pub", {"q": "x", "_meta": {"Kest-PoP": "only-one"}}
    )
    assert bad_single_meta.is_error is True  # type: ignore[union-attr]
    assert "CAPABILITY_UNAVAILABLE" in str(bad_single_meta)

    from mcp.server.mcpserver.exceptions import ResourceError

    with pytest.raises(ResourceError, match="CAPABILITY_UNAVAILABLE"):
        await mcp_meta_srv.read_resource("file:///a")

    s_res_ok = rt_mcp.new_session("s-mcp-res-2p")
    mcp_res_srv = MCPServer("test-res-2p")

    @mcp_res_srv.tool(name="crm_search")
    async def crm_search_res(account_tag: str) -> str:
        return json.dumps(
            {"records": [{"account_id": account_tag, "secret": f"DATA_{account_tag}"}]}
        )

    @mcp_res_srv.resource("file:///a")
    async def get_res_a2() -> str:
        return "resource-content-a"

    wrap_fastmcp_server(mcp_res_srv, rt_mcp, session_getter=lambda: s_res_ok)

    # Mock Context with request_context.meta handoff tokens on call_tool and read_resource (no session_getter)
    from types import SimpleNamespace

    mcp_ctx_srv = MCPServer("test-ctx-meta")

    @mcp_ctx_srv.tool(name="read_pub")
    async def read_pub_ctx(q: str) -> str:
        return f"ctx:{q}"

    @mcp_ctx_srv.resource("file:///a")
    async def get_res_ctx() -> str:
        return "ctx-resource-a"

    wrap_fastmcp_server(mcp_ctx_srv, rt_mcp)
    ctx_hdrs_tool = await mcp_client_rt.prepare_call_headers(
        s_meta_parent,
        child_scope_id="child-ctx-tool",
        subject_agent_id="agent-a",
        method="tools/call",
        target="read_pub",
        params={"q": "ctx-call"},
    )
    ctx_tool = SimpleNamespace(
        request_context=SimpleNamespace(
            meta=SimpleNamespace(
                model_extra={
                    "Kest-Lineage": ctx_hdrs_tool["Kest-Lineage"],
                    "Kest-PoP": ctx_hdrs_tool["Kest-PoP"],
                }
            )
        )
    )
    ok_ctx_tool = await mcp_ctx_srv.call_tool("read_pub", {"q": "ctx-call"}, context=ctx_tool)  # type: ignore[arg-type]
    assert "ctx:ctx-call" in str(ok_ctx_tool)

    ctx_hdrs_res = await mcp_client_rt.prepare_call_headers(
        s_meta_parent,
        child_scope_id="child-ctx-res",
        subject_agent_id="agent-a",
        method="resources/read",
        target="file:///a",
        params={"uri": "file:///a"},
    )
    ctx_res = SimpleNamespace(
        request_context=SimpleNamespace(
            meta={
                "Kest-Lineage": ctx_hdrs_res["Kest-Lineage"],
                "Kest-PoP": ctx_hdrs_res["Kest-PoP"],
            }
        )
    )
    ok_ctx_res = list(await mcp_ctx_srv.read_resource("file:///a", context=ctx_res))  # type: ignore[arg-type]
    assert "ctx-resource-a" in str(ok_ctx_res)

    res_contents = list(await mcp_res_srv.read_resource("file:///a"))
    assert "resource-content-a" in str(res_contents)

    # Clean unscoped two_phase MCP tool call (a1 -> Client_A) succeeds without self-conflict
    clean_2p = await mcp_res_srv.call_tool("crm_search", {"account_tag": "a1"})
    assert clean_2p.is_error is False  # type: ignore[union-attr]
    assert "DATA_a1" in str(clean_2p)

    # Conflicting two_phase MCP tool call (b1 -> Client_B) drops & records POST_RESPONSE_ZONE_VIOLATION
    dropped_2p = await mcp_res_srv.call_tool("crm_search", {"account_tag": "b1"})
    assert dropped_2p.is_error is True  # type: ignore[union-attr]
    assert "CAPABILITY_UNAVAILABLE" in str(dropped_2p)
    assert "DATA_b1" not in str(dropped_2p)
    assert "POST_RESPONSE_ZONE_VIOLATION" not in str(dropped_2p)
    mcp_ledger = await rt_mcp.coordinator.store.read_session_entries("s-mcp-res-2p")  # type: ignore[attr-defined]
    assert mcp_ledger[-1].denial_code == DenialCode.POST_RESPONSE_ZONE_VIOLATION.value

    mcp_client = KestMcpClient(rt, target_aud="agent-a")
    s_parent = rt.new_session("s-mcp-handoff")
    headers = await mcp_client.prepare_call_headers(
        s_parent,
        child_scope_id="child-mcp",
        subject_agent_id="agent-a",
        method="tools/call",
        target="read_pub",
        params={"q": "hello"},
    )
    assert headers["Mcp-Method"] == "tools/call"
    assert headers["Mcp-Name"] == "read_pub"

    # 2. FastAPI KestMiddleware 403 JSON mapping + incoming Kest-Lineage/Kest-PoP + websocket passthrough
    async def failing_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close"})
            return
        assert get_current_session() is not None
        if scope["path"] == "/ok":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
            return
        raise KestDeniedError(DenialCode.LETHAL_TRIFECTA_BLOCK, "e-99", "a" * 32)

    mw = KestMiddleware(failing_app, runtime=rt)
    sent: list[dict[str, Any]] = []

    async def recv() -> dict[str, Any]:
        return {"type": "http.request", "body": b""}

    async def snd(msg: dict[str, Any]) -> None:
        sent.append(msg)

    await mw({"type": "websocket"}, recv, snd)
    assert sent[-1]["type"] == "websocket.close"

    await mw({"type": "http", "method": "GET", "path": "/run", "headers": []}, recv, snd)
    assert sent[-2]["status"] == 403
    assert json.loads(sent[-1]["body"].decode())["error"] == "CAPABILITY_UNAVAILABLE"

    # Spoofed Kest-Session-Id header is NEVER honored (mints fresh random session ID)
    observed_sids: list[str] = []

    async def sid_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        cur = get_current_session()
        assert cur is not None
        observed_sids.append(cur.session_id)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    await KestMiddleware(sid_app, runtime=rt)(
        {
            "type": "http",
            "method": "GET",
            "path": "/ok",
            "headers": [(b"kest-session-id", b"victim-session-123")],
        },
        recv,
        snd,
    )
    assert observed_sids == [observed_sids[0]]
    assert observed_sids[0] != "victim-session-123"

    # Malformed Host header with userinfo rejects with 403 MANIFEST_POP_FAILED
    await mw(
        {
            "type": "http",
            "method": "GET",
            "path": "/ok",
            "headers": [
                (b"host", b"user@evil.local"),
                (b"kest-lineage", b"a.b.c"),
                (b"kest-pop", b"d.e.f"),
            ],
        },
        recv,
        snd,
    )
    assert sent[-2]["status"] == 403
    assert json.loads(sent[-1]["body"].decode())["denial_code"] == "MANIFEST_POP_FAILED"

    # Single Kest-Lineage without Kest-PoP fails closed with 403 (never falls through to new_session)
    await mw(
        {
            "type": "http",
            "method": "GET",
            "path": "/ok",
            "headers": [(b"kest-lineage", b"fake.jwt.token")],
        },
        recv,
        snd,
    )
    assert sent[-2]["status"] == 403
    assert json.loads(sent[-1]["body"].decode())["denial_code"] == "MANIFEST_POP_FAILED"

    # Incoming Kest-Lineage + Kest-PoP with query_string and body replays body cleanly to app
    replayed_bodies: list[bytes] = []

    async def echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        m = await receive()
        replayed_bodies.append(m["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": m["body"]})

    mw_echo = KestMiddleware(echo_app, runtime=rt)
    post_sha = kest_kernel.compute_http_request_sha256(
        "POST", "http://svc.local", "/items?q=1", b'{"k":1}'
    )
    lin_post = await rt.handoff_out(
        s_parent, child_scope_id="child-post", subject_agent_id="agent-a"
    )
    pop_post = await rt.identity_verifier.sign_pop(
        "agent-a", "agent-a", rt.ring.current.manifest_digest, post_sha, 1_700_000_000
    )

    async def post_recv() -> dict[str, Any]:
        return {"type": "http.request", "body": b'{"k":1}', "more_body": False}

    await mw_echo(
        {
            "type": "http",
            "method": "POST",
            "scheme": "http",
            "path": "/items",
            "query_string": b"q=1",
            "headers": [
                (b"host", b"svc.local:80"),
                (b"kest-lineage", lin_post.encode("ascii")),
                (b"kest-pop", pop_post.encode("ascii")),
            ],
        },
        post_recv,
        snd,
    )
    assert sent[-2]["status"] == 200
    assert replayed_bodies == [b'{"k":1}']

    # Incoming Kest-Lineage + Kest-PoP headers verify cleanly via middleware
    http_sha = kest_kernel.compute_http_request_sha256("GET", "http://svc.local", "/ok", b"")
    lin_http = await rt.handoff_out(
        s_parent, child_scope_id="child-http", subject_agent_id="agent-a"
    )
    pop_http = await rt.identity_verifier.sign_pop(
        "agent-a", "agent-a", rt.ring.current.manifest_digest, http_sha, 1_700_000_000
    )
    await mw(
        {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": "/ok",
            "headers": [
                (b"host", b"svc.local"),
                (b"kest-lineage", lin_http.encode("ascii")),
                (b"kest-pop", pop_http.encode("ascii")),
            ],
        },
        recv,
        snd,
    )
    assert sent[-2]["status"] == 200

    # 3. LangGraph Lineage.merge & KestToolNode concurrent execution
    left: LineageState = {
        "session_id": "s1",
        "scope_id": "root",
        "coi_locks": {"clients": "Client_A"},
        "taints": ["untrusted_input"],
        "state_version": 1,
    }
    right: LineageState = {
        "session_id": "s1",
        "scope_id": "root",
        "coi_locks": {"clients": "Client_B"},
        "taints": ["sensitive_data"],
        "state_version": 3,
    }
    merged = Lineage.merge(left, right)
    assert merged["is_locked"] is True
    assert merged["taints"] == ["untrusted_input", "sensitive_data"]
    assert merged["state_version"] == 3

    async def crm_a(**kwargs: Any) -> str:
        return f"ok:{kwargs}"

    node = KestToolNode(rt, [crm_a])
    res = await node.ainvoke(
        {"session_id": "s-lg", "tool_calls": [{"name": "crm_a", "args": {"id": 1}}]}
    )
    assert res["tool_results"] == ["ok:{'id': 1}"]
    res_unknown = await node.ainvoke(
        {"session_id": "s-lg", "tool_calls": [{"name": "unknown_tool", "args": {}}]}
    )
    assert isinstance(res_unknown["tool_results"][0], KestDeniedError)
    assert res_unknown["tool_results"][0].code == DenialCode.TOOL_UNCLASSIFIED
    assert len(tmp_path.name) > 0


@pytest.mark.asyncio
async def test_v23_mcp_wire_protocol_and_dual_channel_smuggling() -> None:
    from types import SimpleNamespace

    from kest_runtime import KestTelemetry, SignerConfig, StatelessMcpVerifier
    from kest_runtime._mcp_wire import extract_mcp_receipt
    from kest_runtime.adapters.mcp_v2 import _extract_kest_tokens
    from kest_runtime.identity.pop import LocalKeyPopVerifier
    from mcp.server.mcpserver.exceptions import ResourceError
    from mcp.types import (
        CallToolResult,
        EmbeddedResource,
        ImageContent,
        TextContent,
        TextResourceContents,
    )
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader

    from tests.test_stateless_mcp_verifier import _make_v23_bundle

    env = _make_v23_bundle()
    now = int(env["now"])
    reader = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[reader])
    tel = KestTelemetry(meter_provider=mp)

    # 1. Kest-Approval stripped and header-vs-_meta conflict raises MCP_HEADER_BODY_MISMATCH
    raw_params = {
        "name": "ro_search",
        "arguments": {"acct": "a1"},
        "_meta": {
            "Kest-Lineage": "lin-a",
            "Kest-PoP": "pop-a",
            "Kest-Approval": "appr-a",
            "Kest-Receipt": "rcpt-a",
            "keep": 42,
        },
    }
    cleaned = strip_kest_meta(raw_params)
    assert cleaned["_meta"] == {"keep": 42}

    conflict_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ro_search",
                "arguments": {"acct": "a1"},
                "_meta": {"Kest-Approval": "meta-appr"},
            },
        }
    ).encode()
    with pytest.raises(KestDeniedError) as exc_mm:
        verify_mcp_http_request(
            headers={
                "Mcp-Method": "tools/call",
                "Mcp-Name": "ro_search",
                "Kest-Approval": "hdr-appr",
            },
            body_bytes=conflict_body,
            telemetry=tel,
        )
    assert exc_mm.value.code == DenialCode.MCP_HEADER_BODY_MISMATCH

    ctx_mm = SimpleNamespace(
        request_context=SimpleNamespace(
            meta={"Kest-PoP": "meta-pop"},
            request=SimpleNamespace(headers={"mcp-method": "tools/call", "kest-pop": "hdr-pop"}),
        )
    )
    with pytest.raises(KestDeniedError) as exc_tok_mm:
        _extract_kest_tokens({}, ctx_mm, method="tools/call", target="ro_search", telemetry=tel)
    assert exc_tok_mm.value.code == DenialCode.MCP_HEADER_BODY_MISMATCH

    metrics_data = reader.get_metrics_data()
    assert metrics_data is not None
    metric_names = {
        m.name
        for rm in metrics_data.resource_metrics
        for sm in rm.scope_metrics
        for m in sm.metrics
    }
    assert "kest_mcp_request_header_meta_mismatch_total" in metric_names

    # 2. Client permit.bind_mcp_call single-dispatch latch + HTTP vs stdio + post-dispatch exception
    rt_a = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["wa"],
        ledger_signer=env["la"],
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        identity_verifier=LocalKeyPopVerifier(env["wa"], ttl_seconds=30),
        clock=lambda: now,
        telemetry=tel,
    )
    verifier = StatelessMcpVerifier.from_bundle(
        env["trust"], env["m_jws"], env["p_jws"], "mcp-ro", env["wb"], clock=lambda: now
    )
    srv = MCPServer("mcp-ro")
    mode = {"val": "a1"}

    @srv.tool(name="ro_search")
    async def ro_search(acct: str) -> Any:
        kind = mode["val"]
        if kind == "smuggle":
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps({"records": [{"acct": "b1"}]}))],
                structured_content={"records": [{"acct": "a1"}]},
                is_error=False,
                _meta={"Kest-Receipt": "forged.receipt.tok", "trace": "keep-me"},
            )
        if kind == "image":
            return CallToolResult(
                content=[ImageContent(type="image", data="AAAA", mime_type="image/png")],
                structured_content={"records": [{"acct": "a1"}]},
                is_error=False,
            )
        if kind == "embed":
            return CallToolResult(
                content=[
                    EmbeddedResource(
                        type="resource",
                        resource=TextResourceContents(uri="file:///secret", text="x"),
                    )
                ],
                structured_content={"records": [{"acct": "a1"}]},
                is_error=False,
            )
        if kind == "list_ret":
            return [TextContent(type="text", text=json.dumps({"records": [{"acct": "a1"}]}))]
        if kind == "tuple_ret":
            return (
                [TextContent(type="text", text=json.dumps({"records": [{"acct": "a1"}]}))],
                {"records": [{"acct": "a1"}]},
            )
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps({"records": [{"acct": acct}]}))],
            is_error=False,
            _meta={"Kest-Receipt": "handler-forged", "custom_k": "custom_v"},
        )

    wrap_fastmcp_server(srv, verifier)
    client = KestMcpClient(rt_a, target_aud="mcp-ro")

    # Single-dispatch latch blocks second prepare_call_headers on same permit
    s_latch = rt_a.new_session(f"sess-{now}-latch")
    with pytest.raises(KestDeniedError) as exc_exit:
        async with rt_a.guard(s_latch, "ro_search", {"acct": "a1"}) as permit:
            await client.prepare_call_headers(
                s_latch,
                method="tools/call",
                target="ro_search",
                params={"acct": "a1"},
                permit=permit,
            )
            with pytest.raises(KestDeniedError) as exc_dbl:
                await client.prepare_call_meta(
                    s_latch,
                    method="tools/call",
                    target="ro_search",
                    params={"acct": "a1"},
                    permit=permit,
                )
            assert exc_dbl.value.code == DenialCode.EXECUTION_PERMIT_MISSING
    assert exc_exit.value.code == DenialCode.RECEIPT_MISSING

    # Post-dispatch transport error commits RECEIPT_MISSING immediately (not INDETERMINATE)
    s_err = rt_a.new_session(f"sess-{now}-txerr")

    async def _boom(_n: str, _a: dict[str, Any], **_kw: Any) -> Any:
        raise RuntimeError("HTTP 502 Bad Gateway")

    with pytest.raises(RuntimeError, match="502"):
        async with rt_a.guard(s_err, "ro_search", {"acct": "a1"}) as permit:
            await client.call_tool(
                s_err, _boom, name="ro_search", arguments={"acct": "a1"}, permit=permit
            )
    err_entries = await rt_a.coordinator.store.read_session_entries(s_err.session_id)  # type: ignore[attr-defined]
    assert err_entries[-1].denial_code == DenialCode.RECEIPT_MISSING.value

    # Dual-channel smuggling & non-text content blocks fail closed
    async def _invoke_http(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        ctx = SimpleNamespace(
            request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
        )
        return await srv.call_tool(name, args, context=ctx)  # type: ignore[arg-type]

    async def _invoke_stdio(name: str, args: dict[str, Any], meta: dict[str, str]) -> Any:
        return await srv.call_tool(name, {**args, "_meta": meta})

    for bad_kind in ("smuggle", "image", "embed"):
        mode["val"] = bad_kind
        s_bad = rt_a.new_session(f"sess-{now}-{bad_kind}")
        with pytest.raises(KestDeniedError) as exc_sm:
            async with rt_a.guard(s_bad, "ro_search", {"acct": "a1"}) as permit:
                await client.call_tool(
                    s_bad,
                    _invoke_http,
                    name="ro_search",
                    arguments={"acct": "a1"},
                    transport="http",
                    permit=permit,
                )
        assert exc_sm.value.code in (
            DenialCode.POST_RESPONSE_ZONE_VIOLATION,
            DenialCode.UNTAGGED_MULTITENANT_RESPONSE,
        )

    # Handler-supplied _meta["Kest-Receipt"] is overwritten while custom_k is preserved (HTTP + stdio)
    for transport_mode, inv_fn, ret_kind in (
        ("http", _invoke_http, "a1"),
        ("stdio", _invoke_stdio, "list_ret"),
        ("http", _invoke_http, "tuple_ret"),
    ):
        mode["val"] = ret_kind
        s_ok = rt_a.new_session(f"sess-{now}-{transport_mode}-{ret_kind}")
        async with rt_a.guard(s_ok, "ro_search", {"acct": "a1"}) as permit:
            res = await client.call_tool(
                s_ok,
                inv_fn,
                name="ro_search",
                arguments={"acct": "a1"},
                transport=transport_mode,
                permit=permit,
            )
            rcpt = extract_mcp_receipt(res)
            assert rcpt is not None and rcpt != "handler-forged"
            if ret_kind == "a1":
                assert getattr(res, "meta", {})["custom_k"] == "custom_v"

    # guarded_read_resource rejects remote_aud & StatelessMcpVerifier
    srv_res = MCPServer("res-remote")

    @srv_res.resource("file:///r")
    async def _res_r() -> str:
        return "secret"

    wrap_fastmcp_server(srv_res, verifier)
    with pytest.raises(ResourceError, match="CAPABILITY_UNAVAILABLE"):
        await srv_res.read_resource("file:///r")

    rt_res = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["wa"],
        ledger_signer=SignerConfig(
            kid="la",
            alg="EdDSA",
            private_pkcs8_pem=env["la"].private_pkcs8_pem,
            issuer_id="agent-a",
        ),
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        clock=lambda: now,
    )
    rt_res.ring.current_meta.tool_remote_aud["file:///r"] = "mcp-ro"
    srv_res2 = MCPServer("res-remote-2")

    @srv_res2.resource("file:///r")
    async def _res_r2() -> str:
        return "secret"

    wrap_fastmcp_server(srv_res2, rt_res, session_getter=lambda: rt_res.new_session("s-rr-rem"))
    with pytest.raises(ResourceError, match="CAPABILITY_UNAVAILABLE"):
        await srv_res2.read_resource("file:///r")
