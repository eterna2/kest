from __future__ import annotations

from typing import Any

import httpx
from fastapi import FastAPI
from mcp.server.mcpserver import MCPServer

from tests.fixtures.sample_unwrapped_app.tools import (
    fetch_external_report,
    read_client_a_memo,
    read_email,
    send_email,
)

fastapi_app = FastAPI(title="sample-unwrapped-app")
http_client = httpx.AsyncClient()
mcp_server = MCPServer("sample-unwrapped-mcp")


@mcp_server.tool(name="read_email")
async def mcp_read_email(msg_id: str) -> dict[str, Any]:
    return read_email(msg_id)


@mcp_server.tool(name="read_client_a_memo")
async def mcp_read_client_a_memo(doc: str) -> dict[str, Any]:
    return read_client_a_memo(doc)


@mcp_server.tool(name="send_email")
async def mcp_send_email(to: str, body: str) -> dict[str, Any]:
    return send_email(to, body)


@mcp_server.tool(name="fetch_external_report")
async def mcp_fetch_external_report() -> str:
    return fetch_external_report(cmd_flag=True)
