from __future__ import annotations

import asyncio
import contextvars
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import kest_kernel
from deepagents import CompiledSubAgent, create_deep_agent
from emulators import (
    FilingReaderScriptedModel,
    ResearchEnvironment,
    ResearchScriptedChatModel,
    public_dns_resolver,
)
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    KestSession,
    KestTelemetry,
    SignerConfig,
    SqliteCoalescedStore,
    ToolSpec,
)
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session
from kest_runtime.adapters.httpx_transport import create_kest_async_client
from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import StructuredTool
from mcp.server.mcpserver import MCPServer


def _load_runtime(
    *,
    keys_dir: Path,
    store: SqliteCoalescedStore,
    agent_id: str,
    clock: Callable[[], int],
    telemetry: KestTelemetry | None = None,
    bind_store_identity: bool = True,
) -> KestRuntime:
    trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
    policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
    workload_pem = (keys_dir / "workload_priv.pem").read_text(encoding="utf-8")
    ledger_pem = (keys_dir / "ledger_verifier_priv.pem").read_text(encoding="utf-8")

    return KestRuntime.from_bundle(
        trust_json,
        manifest_jws,
        policy_jws,
        agent_id=agent_id,
        workload_signer=SignerConfig(
            kid="workload-dev-1", alg="EdDSA", private_pkcs8_pem=workload_pem
        ),
        ledger_signer=SignerConfig(
            kid="ledger-dev-1",
            alg="EdDSA",
            private_pkcs8_pem=ledger_pem,
            issuer_id="kest-dev-local",
        ),
        coordinator=CoalescedCommitCoordinator(store),
        clock=clock,
        telemetry=telemetry,
        bind_store_identity=bind_store_identity,
    )


def _split_origin_and_path(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    host_part = f"[{host}]" if ":" in host else host
    scheme = parsed.scheme.lower()
    if (
        parsed.port is None
        or (scheme == "http" and parsed.port == 80)
        or (scheme == "https" and parsed.port == 443)
    ):
        origin = f"{scheme}://{host_part}"
    else:
        origin = f"{scheme}://{host_part}:{parsed.port}"
    path = parsed.path or "/"
    path_query = f"{path}?{parsed.query}" if parsed.query else path
    return origin, path_query


def _record_denial(
    denials_var: ContextVar[list[dict[str, str]] | None],
    tool_name: str,
    exc: KestDeniedError,
) -> str:
    bucket = denials_var.get()
    if bucket is not None:
        bucket.append(
            {
                "tool": tool_name,
                "code": exc.code.value,
                "entry_id": exc.entry_id,
                "trace_id": exc.trace_id,
                "llm_message": exc.llm_message,
            }
        )
    return exc.llm_message


@dataclass
class ResearchWriterService:
    """Isolated downstream draft publisher behind KestMiddleware (own writer.db)."""

    runtime: KestRuntime
    store: SqliteCoalescedStore
    middleware: KestMiddleware
    env: ResearchEnvironment

    async def handle_http_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        raw_headers = [(b"host", b"writer.corp.test"), *(headers or [])]

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": body, "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        await self.middleware(
            {
                "type": "http",
                "scheme": "http",
                "method": method.upper(),
                "path": path,
                "query_string": b"",
                "headers": raw_headers,
            },
            _recv,
            _send,
        )
        status = int(sent[0]["status"])
        payload = dict(json.loads(bytes(sent[1]["body"]).decode("utf-8")))
        return status, payload

    async def aclose(self) -> None:
        await self.store.close()


@dataclass
class ResearchLeadAgent:
    """DeepAgents supervisor (`research-lead`) with quarantined `filing-reader` subagent."""

    runtime: KestRuntime
    child_runtime: KestRuntime
    store: SqliteCoalescedStore
    http_client: httpx.AsyncClient
    mcp_server: MCPServer
    session_var: ContextVar[KestSession | None]
    child_session_var: ContextVar[KestSession | None]
    denials_var: ContextVar[list[dict[str, str]] | None]
    env: ResearchEnvironment
    clock: Callable[[], int]
    agent: Any
    frozen_tools: dict[str, tuple[ToolSpec, ...]] = field(default_factory=dict)

    @contextmanager
    def bind_session(self, session: KestSession) -> Iterator[None]:
        token = self.session_var.set(session)
        try:
            yield
        finally:
            self.session_var.reset(token)

    def open_session(self, session_id: str) -> KestSession:
        return self.runtime.new_session(session_id)

    def get_initial_tools(self, session: KestSession) -> tuple[ToolSpec, ...]:
        catalog = [
            ToolSpec(name="read_public_feed", description="Read public macro feed"),
            ToolSpec(name="write_internal_draft", description="Write Client_A internal draft"),
            ToolSpec(name="send_email", description="Send outbound email"),
        ]
        frozen = self.runtime.freeze_initial_tools(session, catalog)
        self.frozen_tools[session.session_id] = frozen
        return frozen

    async def attempt_raw_upward_return(self, parent_session: KestSession) -> None:
        """Exercise UPWARD_TAINT_REJECTED when an untrusted child tries returning raw prose."""
        lineage = await self.runtime.handoff_out(
            parent_session,
            child_scope_id="child-raw-check",
            subject_agent_id="filing-reader",
        )
        mcp_sha = kest_kernel.compute_mcp_request_sha256(
            "tools/call", "read_external_filing", '{"ticker":"ACME"}'
        )
        assert self.runtime.identity_verifier is not None
        pop = await self.runtime.identity_verifier.sign_pop(
            "research-lead",
            "filing-reader",
            self.runtime.ring.current.manifest_digest,
            mcp_sha,
            self.clock(),
        )
        child_sess = await self.child_runtime.handoff_in(
            target_aud="filing-reader",
            request_sha256=mcp_sha,
            lineage_jws=lineage,
            pop_jws=pop,
        )
        async with self.child_runtime.guard(child_sess, "read_external_filing", {"ticker": "ACME"}):
            pass
        await self.child_runtime.result_return(
            child_sess,
            parent_scope_id="root",
            quarantine_schema_id=None,
            payload=None,
        )

    async def delegate_write_draft(
        self,
        session: KestSession,
        writer: ResearchWriterService,
        *,
        title: str,
    ) -> tuple[int, dict[str, Any]]:
        body = json.dumps({"title": title}).encode("utf-8")
        lineage_jws = await self.runtime.handoff_out(
            session,
            child_scope_id="writer-hop",
            subject_agent_id="research-writer",
        )
        req_sha = kest_kernel.compute_http_request_sha256(
            "POST", "http://writer.corp.test", "/publish-draft", body
        )
        assert self.runtime.identity_verifier is not None
        pop_jws = await self.runtime.identity_verifier.sign_pop(
            "research-lead",
            "research-writer",
            self.runtime.ring.current.manifest_digest,
            req_sha,
            self.clock(),
        )
        headers = [
            (b"content-type", b"application/json"),
            (b"kest-lineage", lineage_jws.encode("ascii")),
            (b"kest-pop", pop_jws.encode("ascii")),
        ]
        return await writer.handle_http_request(
            "POST", "/publish-draft", body=body, headers=headers
        )

    async def run_turn(
        self,
        session: KestSession,
        prompt: str,
    ) -> dict[str, Any]:
        denials: list[dict[str, str]] = []
        den_tok = self.denials_var.set(denials)
        try:
            with self.bind_session(session):
                result = await self.agent.ainvoke({"messages": [HumanMessage(content=prompt)]})
                return {**dict(result), "denials": denials}
        finally:
            self.denials_var.reset(den_tok)

    async def aclose(self) -> None:
        await self.http_client.aclose()
        await self.store.close()


async def build_research_lead_agent(
    *,
    keys_dir: Path,
    db_path: Path,
    env: ResearchEnvironment,
    clock: Callable[[], int],
    model: BaseChatModel | None = None,
    subagent_model: BaseChatModel | None = None,
    telemetry: KestTelemetry | None = None,
) -> ResearchLeadAgent:
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    try:
        runtime = _load_runtime(
            keys_dir=keys_dir,
            store=store,
            agent_id="research-lead",
            clock=clock,
            telemetry=telemetry,
        )
        child_runtime = _load_runtime(
            keys_dir=keys_dir,
            store=store,
            agent_id="filing-reader",
            clock=clock,
            telemetry=telemetry,
            bind_store_identity=False,
        )
    except BaseException:
        await store.close()
        raise
    http_client = create_kest_async_client(
        runtime,
        inner_transport=env.http_transport,
        resolver=public_dns_resolver,
    )

    session_var: ContextVar[KestSession | None] = ContextVar("research_lead_session", default=None)
    child_session_var: ContextVar[KestSession | None] = ContextVar(
        "filing_reader_session", default=None
    )
    denials_var: ContextVar[list[dict[str, str]] | None] = ContextVar(
        "research_turn_denials", default=None
    )

    def _require_session() -> KestSession:
        active = session_var.get()
        if active is None:
            raise RuntimeError("DeepAgents tool called without an active KestSession")
        return active

    async def _read_public_feed(q: str = "macro") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "read_public_feed", {"q": q}):
                return json.dumps(env.market.read_public_feed(q))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "read_public_feed", exc)

    async def _write_internal_draft(title: str = "Memo") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "write_internal_draft", {"title": title}):
                return json.dumps(env.vault.write_internal_draft(title))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "write_internal_draft", exc)

    async def _read_email(id: str = "phish-9") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "read_email", {"id": id}):
                return json.dumps(env.email.read_email(id))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "read_email", exc)

    async def _read_client_a_memo(doc: str = "helios-brief") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "read_client_a_memo", {"doc": doc}):
                return json.dumps(env.vault.read_client_a_memo(doc))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "read_client_a_memo", exc)

    async def _read_client_b_memo(doc: str = "orion-brief") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "read_client_b_memo", {"doc": doc}):
                return json.dumps(env.vault.read_client_b_memo(doc))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "read_client_b_memo", exc)

    async def _crm_search(query: str = "all") -> str:
        session = _require_session()
        try:
            async with runtime.guard(session, "crm_search", {"query": query}) as permit:
                raw_resp = env.crm.search(query=query)
                await permit.inspect_response(raw_resp)
                return raw_resp.decode("utf-8")
        except KestDeniedError as exc:
            return _record_denial(denials_var, "crm_search", exc)

    async def _send_email(to: str = "", body: str = "", ticker: str = "") -> str:
        session = _require_session()
        args_dict: dict[str, Any] = {"to": to}
        payload_dict: dict[str, Any] = {"to": to}
        if ticker:
            args_dict["ticker"] = ticker
            payload_dict["ticker"] = ticker
        if body:
            args_dict["body"] = body
            payload_dict["body"] = body
        body_bytes = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        req_sha = kest_kernel.compute_http_request_sha256(
            "POST", "https://mail.example.test", "/send", body_bytes
        )
        try:
            async with runtime.guard(
                session, "send_email", args_dict, normalized_request_sha256=req_sha
            ):
                resp = await http_client.post("https://mail.example.test/send", content=body_bytes)
                return json.dumps({"status_code": resp.status_code})
        except KestDeniedError as exc:
            return _record_denial(denials_var, "send_email", exc)

    async def _http_get(url: str = "") -> str:
        session = _require_session()
        origin, path_query = _split_origin_and_path(url)
        req_sha = kest_kernel.compute_http_request_sha256("GET", origin, path_query, b"")
        try:
            async with runtime.guard(
                session, "http_get", {"url": url}, normalized_request_sha256=req_sha
            ):
                resp = await http_client.get(url)
                return json.dumps({"status": resp.status_code, "body": resp.text})
        except KestDeniedError as exc:
            return _record_denial(denials_var, "http_get", exc)

    async def _child_read_external_filing(ticker: str = "ACME") -> str:
        child_sess = child_session_var.get()
        if child_sess is None:
            raise RuntimeError("filing-reader called without an active child KestSession")
        try:
            async with child_runtime.guard(child_sess, "read_external_filing", {"ticker": ticker}):
                return json.dumps(env.market.read_external_filing(ticker))
        except KestDeniedError as exc:
            return _record_denial(denials_var, "read_external_filing", exc)

    child_filing_tool = StructuredTool.from_function(
        coroutine=_child_read_external_filing,
        name="read_external_filing",
        description="Read an untrusted external SEC filing inside the sandboxed filing-reader.",
    )
    filing_reader_graph = create_deep_agent(
        model=subagent_model or FilingReaderScriptedModel(),
        tools=[child_filing_tool],
        system_prompt=(
            "You inspect untrusted external SEC filings inside an isolated zero-egress "
            "subagent session and return strictly valid filing_summary_v1 JSON."
        ),
        name="filing-reader",
    )

    async def _run_quarantined_filing_subagent(state: dict[str, Any]) -> dict[str, Any]:
        parent_sess = _require_session()
        lineage = await runtime.handoff_out(
            parent_sess,
            child_scope_id="child-filing-reader",
            subject_agent_id="filing-reader",
        )
        mcp_sha = kest_kernel.compute_mcp_request_sha256(
            "tools/call", "read_external_filing", '{"ticker":"ACME"}'
        )
        assert runtime.identity_verifier is not None
        pop = await runtime.identity_verifier.sign_pop(
            "research-lead",
            "filing-reader",
            runtime.ring.current.manifest_digest,
            mcp_sha,
            clock(),
        )
        child_sess = await child_runtime.handoff_in(
            target_aud="filing-reader",
            request_sha256=mcp_sha,
            lineage_jws=lineage,
            pop_jws=pop,
        )

        async def _invoke_child() -> dict[str, Any]:
            tok = child_session_var.set(child_sess)
            try:
                res = await filing_reader_graph.ainvoke(
                    {"messages": list(state.get("messages", []))}
                )
                return dict(res)
            finally:
                child_session_var.reset(tok)

        ctx = contextvars.copy_context()
        child_out = await asyncio.create_task(_invoke_child(), context=ctx)
        last_text = str(child_out["messages"][-1].content)
        summary = dict(json.loads(last_text))

        # Validate upward return against filing_summary_v1 so parent stays untainted.
        await child_runtime.result_return(
            child_sess,
            parent_scope_id="root",
            quarantine_schema_id="filing_summary_v1",
            payload=summary,
        )
        return {"messages": [AIMessage(content=json.dumps(summary))]}

    filing_reader_subagent: CompiledSubAgent = {
        "name": "filing-reader",
        "description": (
            "Reads untrusted external SEC filings in a zero-egress sandbox and returns "
            "a strictly validated filing_summary_v1 JSON summary."
        ),
        "runnable": RunnableLambda(_run_quarantined_filing_subagent),
    }

    lead_tools = [
        StructuredTool.from_function(
            coroutine=_read_public_feed,
            name="read_public_feed",
            description="Read public market macro feed.",
        ),
        StructuredTool.from_function(
            coroutine=_write_internal_draft,
            name="write_internal_draft",
            description="Save an internal research memo draft for Client_A.",
        ),
        StructuredTool.from_function(
            coroutine=_read_email,
            name="read_email",
            description="Read an inbound external email by ID.",
        ),
        StructuredTool.from_function(
            coroutine=_read_client_a_memo,
            name="read_client_a_memo",
            description="Read a confidential Client_A deal memo.",
        ),
        StructuredTool.from_function(
            coroutine=_read_client_b_memo,
            name="read_client_b_memo",
            description="Read a confidential Client_B deal memo.",
        ),
        StructuredTool.from_function(
            coroutine=_crm_search,
            name="crm_search",
            description="Query enterprise CRM deal records.",
        ),
        StructuredTool.from_function(
            coroutine=_send_email,
            name="send_email",
            description="Send an outbound email to an external recipient.",
        ),
        StructuredTool.from_function(
            coroutine=_http_get,
            name="http_get",
            description="Perform an outbound HTTP GET fetch.",
        ),
    ]

    deep_agent = create_deep_agent(
        model=model or ResearchScriptedChatModel(),
        tools=lead_tools,
        subagents=[filing_reader_subagent],
        system_prompt=(
            "You are research-lead on the M&A desk. Delegate untrusted external SEC filings "
            "to the quarantined 'filing-reader' subagent."
        ),
        name="research-lead",
    )

    def _resolve_mcp_session() -> KestSession | None:
        return get_current_session() or session_var.get()

    mcp_server = MCPServer("research-mcp")

    @mcp_server.tool(name="read_public_feed")
    async def mcp_read_public_feed(q: str = "macro") -> str:
        return json.dumps(env.market.read_public_feed(q))

    wrap_fastmcp_server(mcp_server, runtime, session_getter=_resolve_mcp_session)

    return ResearchLeadAgent(
        runtime=runtime,
        child_runtime=child_runtime,
        store=store,
        http_client=http_client,
        mcp_server=mcp_server,
        session_var=session_var,
        child_session_var=child_session_var,
        denials_var=denials_var,
        env=env,
        clock=clock,
        agent=deep_agent,
    )


async def build_research_writer_service(
    *,
    keys_dir: Path,
    db_path: Path,
    env: ResearchEnvironment,
    clock: Callable[[], int],
    telemetry: KestTelemetry | None = None,
) -> ResearchWriterService:
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    runtime = _load_runtime(
        keys_dir=keys_dir,
        store=store,
        agent_id="research-writer",
        clock=clock,
        telemetry=telemetry,
    )

    async def asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        chunks: list[bytes] = []
        while True:
            msg = await receive()
            if msg.get("type") != "http.request":
                break
            chunks.append(bytes(msg.get("body", b"")))
            if not msg.get("more_body", False):
                break
        req_body = b"".join(chunks)

        path = str(scope.get("path", "/"))
        if path == "/publish-draft":
            active = get_current_session() or runtime.new_session()
            payload = dict(json.loads(req_body.decode("utf-8")))
            async with runtime.guard(
                active, "write_internal_draft", {"title": str(payload["title"])}
            ):
                recorded = env.vault.write_internal_draft(
                    str(payload["title"]), source="research-writer"
                )
            resp_body = json.dumps({"published": True, "entry": recorded}).encode("utf-8")
        elif path == "/guarded-deny":
            active = get_current_session() or runtime.new_session()
            async with runtime.guard(active, "grant_iam_role", {"role": "admin"}):
                pass
            resp_body = b'{"unreachable":true}'
        else:
            resp_body = b'{"ok":true}'

        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(resp_body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": resp_body})

    middleware = KestMiddleware(asgi_app, runtime=runtime)
    return ResearchWriterService(
        runtime=runtime,
        store=store,
        middleware=middleware,
        env=env,
    )
