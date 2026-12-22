from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

MCP_DIR = Path(__file__).resolve().parent / "mcp-websearch"
MCP_ENTRY = MCP_DIR / "node_modules" / "open-websearch" / "build" / "index.js"


def is_open_websearch_installed() -> bool:
    return MCP_ENTRY.is_file()


def _resolve_node_command() -> list[str]:
    proto = shutil.which("proto")
    if proto is not None:
        return [proto, "run", "node", "--"]
    node = shutil.which("node")
    if node is not None:
        return [node]
    raise RuntimeError(
        "Neither `proto` nor `node` was found on PATH to run open-websearch MCP server."
    )


class OpenWebSearchClient:
    """Thread-safe stdio MCP client for the pinned local open-websearch package.

    Uses ``subprocess.Popen`` via ``asyncio.to_thread`` so it works seamlessly on
    Windows ``SelectorEventLoop`` (required by async ``psycopg``).
    Disables all URL-fetch tools so only ``search`` is exposed (least privilege).
    """

    def __init__(
        self,
        *,
        entry_path: Path = MCP_ENTRY,
        default_engine: str = "duckduckgo",
        allowed_engines: str = "duckduckgo,bing,hackernews",
        timeout_s: float = 20.0,
    ) -> None:
        self._entry_path = entry_path
        self._default_engine = default_engine
        self._allowed_engines = allowed_engines
        self._timeout_s = timeout_s
        self._proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._lock = threading.Lock()

    def _ensure_started_sync(self) -> subprocess.Popen[bytes]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        if not self._entry_path.is_file():
            raise RuntimeError(
                f"open-websearch is not installed at {self._entry_path}. "
                "Run `proto run moon -- run postgres-workbench:mcp-install`."
            )
        env = os.environ.copy()
        env.update(
            {
                "MODE": "stdio",
                "DEFAULT_SEARCH_ENGINE": self._default_engine,
                "ALLOWED_SEARCH_ENGINES": self._allowed_engines,
                "SEARCH_MODE": "request",
                # Least privilege: expose only `search`, disable arbitrary URL fetching.
                "MCP_TOOL_FETCH_LINUXDO_NAME": "<disabled>",
                "MCP_TOOL_FETCH_CSDN_NAME": "<disabled>",
                "MCP_TOOL_FETCH_GITHUB_NAME": "<disabled>",
                "MCP_TOOL_FETCH_JUEJIN_NAME": "<disabled>",
                "MCP_TOOL_FETCH_WEB_NAME": "<disabled>",
            }
        )
        cmd = [*_resolve_node_command(), str(self._entry_path)]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        self._rpc_sync(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "kest-postgres-workbench", "version": "2.2.0"},
            },
        )
        self._notify_sync("notifications/initialized")
        return self._proc

    def _notify_sync(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self._proc.stdin.flush()

    def _rpc_sync(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None
        assert self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self._proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        self._proc.stdin.flush()

        proc = self._proc
        stdout = proc.stdout
        assert stdout is not None

        result_holder: dict[str, Any] = {}
        error_holder: list[BaseException] = []

        def _reader() -> None:
            try:
                while True:
                    line = stdout.readline()
                    if not line:
                        error_holder.append(
                            RuntimeError("open-websearch MCP server exited before replying.")
                        )
                        return
                    text = line.decode("utf-8", errors="replace").strip()
                    if not text:
                        continue
                    try:
                        msg = dict(json.loads(text))
                    except ValueError:
                        continue
                    if msg.get("id") == req_id:
                        if "error" in msg:
                            error_holder.append(
                                RuntimeError(f"open-websearch MCP error: {msg['error']}")
                            )
                        else:
                            result_holder["result"] = dict(msg.get("result") or {})
                        return
            except BaseException as exc:  # noqa: BLE001 - marshal thread exception to caller
                error_holder.append(exc)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        t.join(timeout=self._timeout_s)
        if t.is_alive():
            self._close_locked()
            raise TimeoutError(
                f"open-websearch MCP call {method!r} timed out after {self._timeout_s}s."
            )
        if error_holder:
            raise error_holder[0]
        return dict(result_holder.get("result") or {})

    def _search_sync(
        self,
        query: str,
        *,
        limit: int = 3,
        engine: str | None = None,
    ) -> dict[str, Any]:
        clamped_limit = max(1, min(10, int(limit)))
        chosen_engine = (engine or self._default_engine).strip().lower()
        allowed = {e.strip().lower() for e in self._allowed_engines.split(",") if e.strip()}
        if chosen_engine not in allowed:
            chosen_engine = self._default_engine

        with self._lock:
            self._ensure_started_sync()
            result = self._rpc_sync(
                "tools/call",
                {
                    "name": "search",
                    "arguments": {
                        "query": query,
                        "limit": clamped_limit,
                        "engines": [chosen_engine],
                    },
                },
            )

        content = result.get("content") or []
        raw_text = ""
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                raw_text = str(item.get("text", ""))
                break
        if not raw_text:
            return {"query": query, "engine": chosen_engine, "results": []}
        try:
            parsed = dict(json.loads(raw_text))
        except ValueError:
            return {"query": query, "engine": chosen_engine, "raw": raw_text[:1500]}

        compact_results = []
        for row in list(parsed.get("results") or [])[:clamped_limit]:
            if isinstance(row, dict):
                compact_results.append(
                    {
                        "title": str(row.get("title", ""))[:180],
                        "url": str(row.get("url", ""))[:300],
                        "description": str(row.get("description", ""))[:300],
                        "source": str(row.get("source", "")),
                    }
                )
        return {
            "query": str(parsed.get("query", query)),
            "engine": chosen_engine,
            "total_results": len(compact_results),
            "results": compact_results,
        }

    async def search(
        self,
        query: str,
        *,
        limit: int = 3,
        engine: str | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._search_sync, query, limit=limit, engine=engine)

    def _close_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None or proc.poll() is not None:
            return
        try:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=3.0)
        except (subprocess.TimeoutExpired, OSError):
            proc.kill()

    def close_sync(self) -> None:
        with self._lock:
            self._close_locked()

    async def close(self) -> None:
        await asyncio.to_thread(self.close_sync)


if __name__ == "__main__":

    async def _smoke() -> None:
        client = OpenWebSearchClient()
        try:
            res = await client.search(" ".join(sys.argv[1:]) or "Model Context Protocol", limit=2)
            print(json.dumps(res, indent=2))
        finally:
            await client.close()

    asyncio.run(_smoke())
