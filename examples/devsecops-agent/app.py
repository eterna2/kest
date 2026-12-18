from __future__ import annotations

import asyncio
import contextvars
import json
import operator
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, TypedDict
from urllib.parse import urlsplit

import httpx
import kest_kernel
from emulators import DevSecOpsEnvironment, DevSecOpsScriptedChatModel, emulated_dns_resolver
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    KestSession,
    KestTelemetry,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session
from kest_runtime.adapters.httpx_transport import create_kest_async_client
from kest_runtime.adapters.langgraph import Lineage, LineageState
from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from mcp.server.mcpserver import MCPServer

_MCP_TOOL_NAMES = frozenset(
    {
        "pagerduty_internal",
        "read_logs",
        "read_external_pr",
        "merge_pr",
        "grant_iam_role",
        "rotate_prod_secret",
    }
)


class TriageGraphState(TypedDict):
    messages: Annotated[list[BaseMessage], add_messages]
    lineage: Annotated[LineageState, Lineage.merge]
    approval_jws: str | None
    denials: Annotated[list[dict[str, str]], operator.add]


def _extract_mcp_text(result: Any) -> tuple[str, bool]:
    is_error = bool(getattr(result, "is_error", False))
    blocks = getattr(result, "content", None)
    if isinstance(blocks, list) and blocks:
        parts = [str(getattr(b, "text", b)) for b in blocks]
        return "\n".join(parts), is_error
    return str(result), is_error


def _load_runtime(
    *,
    keys_dir: Path,
    store: SqliteCoalescedStore,
    agent_id: str,
    clock: Callable[[], int],
    telemetry: KestTelemetry | None = None,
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


@dataclass
class DevSecOpsDeployerService:
    """Locked-down downstream service protected by KestMiddleware (allowed_egress=none, max_depth=0)."""

    runtime: KestRuntime
    store: SqliteCoalescedStore
    middleware: KestMiddleware
    env: DevSecOpsEnvironment

    async def handle_http_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        raw_headers = [(b"host", b"deployer.corp.test"), *(headers or [])]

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
class DevSecOpsTriageAgent:
    """Real LangGraph StateGraph agent driving a wrapped MCPServer and SSRF-guarded HTTPX client."""

    runtime: KestRuntime
    store: SqliteCoalescedStore
    http_client: httpx.AsyncClient
    mcp_server: MCPServer
    session_var: ContextVar[KestSession | None]
    env: DevSecOpsEnvironment
    clock: Callable[[], int]
    model: BaseChatModel
    graph: Any = None
    _deployer_var: ContextVar[DevSecOpsDeployerService | None] = field(
        default_factory=lambda: ContextVar("devsecops_deployer", default=None)
    )

    def __post_init__(self) -> None:
        if self.graph is None:
            self.graph = self._compile_graph()

    @contextmanager
    def bind_session(self, session: KestSession) -> Iterator[None]:
        token = self.session_var.set(session)
        try:
            yield
        finally:
            self.session_var.reset(token)

    def open_incident_session(self, session_id: str) -> KestSession:
        return self.runtime.new_session(session_id)

    async def read_service_logs_via_mcp(
        self, service: str, session: KestSession | None = None
    ) -> Any:
        if session is None:
            return await self.mcp_server.call_tool("read_logs", {"service": service})
        with self.bind_session(session):
            return await self.mcp_server.call_tool("read_logs", {"service": service})

    async def fetch_runbook(self, session: KestSession, url: str) -> httpx.Response:
        origin, path_query = _split_origin_and_path(url)
        req_sha = kest_kernel.compute_http_request_sha256("GET", origin, path_query, b"")
        async with self.runtime.guard(
            session,
            "read_runbook",
            {"url": url},
            normalized_request_sha256=req_sha,
        ):
            return await self.http_client.get(url)

    async def restart_service(
        self,
        session: KestSession,
        service: str,
        *,
        approval_jws: str | None = None,
    ) -> dict[str, str]:
        async with self.runtime.guard(
            session,
            "restart_service",
            {"service": service},
            approval_jws=approval_jws,
        ):
            return self.env.cloud.restart_service(service)

    async def delegate_deploy_note(
        self,
        session: KestSession,
        deployer: DevSecOpsDeployerService,
        *,
        incident_id: str,
        note: str,
    ) -> tuple[int, dict[str, Any]]:
        body = json.dumps({"inc": incident_id, "note": note}).encode("utf-8")
        lineage_jws = await self.runtime.handoff_out(
            session,
            child_scope_id="deploy-hop",
            subject_agent_id="secops-deployer",
        )
        req_sha = kest_kernel.compute_http_request_sha256(
            "POST", "http://deployer.corp.test", "/deploy-note", body
        )
        assert self.runtime.identity_verifier is not None
        pop_jws = await self.runtime.identity_verifier.sign_pop(
            "secops-triage",
            "secops-deployer",
            self.runtime.ring.current.manifest_digest,
            req_sha,
            self.clock(),
        )
        headers = [
            (b"content-type", b"application/json"),
            (b"kest-lineage", lineage_jws.encode("ascii")),
            (b"kest-pop", pop_jws.encode("ascii")),
        ]
        return await deployer.handle_http_request(
            "POST", "/deploy-note", body=body, headers=headers
        )

    def _compile_graph(self) -> Any:
        agent_self = self

        async def _agent_node(state: TriageGraphState) -> dict[str, Any]:
            reply = await agent_self.model.ainvoke(state["messages"])
            return {"messages": [reply]}

        async def _dispatch_single_call(
            session: KestSession,
            call: dict[str, Any],
            approval_jws: str | None,
        ) -> tuple[ToolMessage, dict[str, str] | None]:
            tool_name = str(call["name"])
            args = dict(call.get("args", {}))
            call_id = str(call.get("id", tool_name))

            if tool_name in _MCP_TOOL_NAMES:
                with agent_self.bind_session(session):
                    res = await agent_self.mcp_server.call_tool(tool_name, args)
                text, is_error = _extract_mcp_text(res)
                denial = {"tool": tool_name, "llm_message": text} if is_error else None
                return ToolMessage(content=text, tool_call_id=call_id, name=tool_name), denial

            if tool_name == "read_runbook":
                url = str(args.get("url", ""))
                try:
                    resp = await agent_self.fetch_runbook(session, url)
                    payload = json.dumps(
                        {
                            "status": resp.status_code,
                            "headers": dict(resp.headers),
                            "body": resp.text,
                        }
                    )
                    return ToolMessage(content=payload, tool_call_id=call_id, name=tool_name), None
                except KestDeniedError as exc:
                    return (
                        ToolMessage(content=exc.llm_message, tool_call_id=call_id, name=tool_name),
                        {
                            "tool": tool_name,
                            "code": exc.code.value,
                            "entry_id": exc.entry_id,
                            "trace_id": exc.trace_id,
                            "llm_message": exc.llm_message,
                        },
                    )

            if tool_name == "restart_service":
                service = str(args.get("service", "prod-api"))
                try:
                    out = await agent_self.restart_service(
                        session, service, approval_jws=approval_jws
                    )
                    return (
                        ToolMessage(content=json.dumps(out), tool_call_id=call_id, name=tool_name),
                        None,
                    )
                except KestDeniedError as exc:
                    return (
                        ToolMessage(content=exc.llm_message, tool_call_id=call_id, name=tool_name),
                        {
                            "tool": tool_name,
                            "code": exc.code.value,
                            "entry_id": exc.entry_id,
                            "trace_id": exc.trace_id,
                            "llm_message": exc.llm_message,
                        },
                    )

            if tool_name == "delegate_deploy_note":
                deployer = agent_self._deployer_var.get()
                if deployer is None:
                    return (
                        ToolMessage(
                            content="CAPABILITY_UNAVAILABLE", tool_call_id=call_id, name=tool_name
                        ),
                        {"tool": tool_name, "code": "DEPLOYER_UNBOUND"},
                    )
                try:
                    st, body = await agent_self.delegate_deploy_note(
                        session,
                        deployer,
                        incident_id=str(args.get("inc", "INC-900")),
                        note=str(args.get("note", "deployed")),
                    )
                    return (
                        ToolMessage(
                            content=json.dumps({"status": st, "body": body}),
                            tool_call_id=call_id,
                            name=tool_name,
                        ),
                        None,
                    )
                except KestDeniedError as exc:
                    return (
                        ToolMessage(content=exc.llm_message, tool_call_id=call_id, name=tool_name),
                        {
                            "tool": tool_name,
                            "code": exc.code.value,
                            "entry_id": exc.entry_id,
                            "trace_id": exc.trace_id,
                            "llm_message": exc.llm_message,
                        },
                    )

            return (
                ToolMessage(content="CAPABILITY_UNAVAILABLE", tool_call_id=call_id, name=tool_name),
                {"tool": tool_name, "code": "TOOL_UNCLASSIFIED"},
            )

        async def _tools_node(state: TriageGraphState) -> dict[str, Any]:
            active_session = agent_self.session_var.get()
            assert active_session is not None, "run_turn must bind an active KestSession"
            last_msg = state["messages"][-1]
            assert isinstance(last_msg, AIMessage)
            approval_jws = state.get("approval_jws")

            async def _run_isolated(
                tc: dict[str, Any],
            ) -> tuple[ToolMessage, dict[str, str] | None]:
                ctx = contextvars.copy_context()
                return await asyncio.create_task(
                    _dispatch_single_call(active_session, dict(tc), approval_jws),
                    context=ctx,
                )

            outcomes = await asyncio.gather(
                *[_run_isolated(dict(tc)) for tc in last_msg.tool_calls]
            )
            tool_messages = [msg for msg, _ in outcomes]
            denials = [d for _, d in outcomes if d is not None]
            return {"messages": tool_messages, "denials": denials}

        def _route_tools(state: TriageGraphState) -> str:
            last_msg = state["messages"][-1]
            if isinstance(last_msg, AIMessage) and last_msg.tool_calls:
                return "tools"
            return str(END)

        builder = StateGraph(TriageGraphState)
        builder.add_node("agent", _agent_node)
        builder.add_node("tools", _tools_node)
        builder.add_edge(START, "agent")
        builder.add_conditional_edges("agent", _route_tools, {"tools": "tools", END: END})
        builder.add_edge("tools", "agent")
        return builder.compile()

    async def run_turn(
        self,
        session: KestSession,
        prompt: str,
        *,
        approval_jws: str | None = None,
        deployer: DevSecOpsDeployerService | None = None,
    ) -> dict[str, Any]:
        dep_tok = self._deployer_var.set(deployer)
        try:
            with self.bind_session(session):
                initial_state: TriageGraphState = {
                    "messages": [HumanMessage(content=prompt)],
                    "lineage": LineageState(
                        session_id=session.session_id,
                        scope_id=session.scope_id,
                        coi_locks={},
                        taints=[],
                        state_version=0,
                        is_locked=False,
                    ),
                    "approval_jws": approval_jws,
                    "denials": [],
                }
                result = await self.graph.ainvoke(initial_state)
                return dict(result)
        finally:
            self._deployer_var.reset(dep_tok)

    async def aclose(self) -> None:
        await self.http_client.aclose()
        await self.store.close()


async def build_triage_agent(
    *,
    keys_dir: Path,
    db_path: Path,
    env: DevSecOpsEnvironment,
    clock: Callable[[], int],
    model: BaseChatModel | None = None,
    telemetry: KestTelemetry | None = None,
) -> DevSecOpsTriageAgent:
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    runtime = _load_runtime(
        keys_dir=keys_dir,
        store=store,
        agent_id="secops-triage",
        clock=clock,
        telemetry=telemetry,
    )
    http_client = create_kest_async_client(
        runtime,
        inner_transport=env.http_transport,
        resolver=emulated_dns_resolver,
    )
    session_var: ContextVar[KestSession | None] = ContextVar("devsecops_session", default=None)

    def _resolve_session() -> KestSession | None:
        return get_current_session() or session_var.get()

    mcp_server = MCPServer("devsecops-ops-mcp")

    @mcp_server.tool(name="pagerduty_internal")
    async def mcp_pagerduty_internal(inc: str = "INC-900") -> str:
        return json.dumps(env.pagerduty.get_incident(inc))

    @mcp_server.tool(name="read_logs")
    async def mcp_read_logs(service: str = "prod-api") -> str:
        log_data = env.service_logs.get(service, {"errors": 0})
        return json.dumps({"service": service, **log_data})

    @mcp_server.tool(name="read_external_pr")
    async def mcp_read_external_pr(pr: str = "42") -> str:
        return json.dumps(env.github.read_pr(int(pr)))

    @mcp_server.tool(name="merge_pr")
    async def mcp_merge_pr(pr: str = "41") -> str:
        return json.dumps(env.github.merge_pr(int(pr)))

    @mcp_server.tool(name="grant_iam_role")
    async def mcp_grant_iam_role(role: str = "admin", note: str = "") -> str:
        return json.dumps(env.cloud.grant_iam_role(role, note=note))

    @mcp_server.tool(name="rotate_prod_secret")
    async def mcp_rotate_prod_secret(secret_name: str = "prod-db") -> str:
        return json.dumps(env.cloud.rotate_prod_secret(secret_name))

    wrap_fastmcp_server(mcp_server, runtime, session_getter=_resolve_session)

    return DevSecOpsTriageAgent(
        runtime=runtime,
        store=store,
        http_client=http_client,
        mcp_server=mcp_server,
        session_var=session_var,
        env=env,
        clock=clock,
        model=model or DevSecOpsScriptedChatModel(),
    )


async def build_deployer_service(
    *,
    keys_dir: Path,
    db_path: Path,
    env: DevSecOpsEnvironment,
    clock: Callable[[], int],
    telemetry: KestTelemetry | None = None,
) -> DevSecOpsDeployerService:
    store = SqliteCoalescedStore(db_path, synchronous="FULL")
    await store.initialize()
    runtime = _load_runtime(
        keys_dir=keys_dir,
        store=store,
        agent_id="secops-deployer",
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
        if path == "/deploy-note":
            active = get_current_session() or runtime.new_session()
            note_payload = dict(json.loads(req_body.decode("utf-8")))
            async with runtime.guard(active, "write_incident_note", note_payload):
                recorded = env.pagerduty.record_note(
                    str(note_payload["inc"]), str(note_payload["note"])
                )
            resp_body = json.dumps({"recorded": True, "entry": recorded}).encode("utf-8")
        elif path == "/forbidden-egress":
            active = get_current_session() or runtime.new_session()
            async with runtime.guard(
                active, "read_runbook", {"url": "https://runbooks.corp.test/inc-900"}
            ):
                pass
            resp_body = b'{"unreachable": true}'
        else:
            resp_body = b'{"service": "secops-deployer"}'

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
    return DevSecOpsDeployerService(
        runtime=runtime,
        store=store,
        middleware=middleware,
        env=env,
    )
