from __future__ import annotations

import asyncio
import sys
from typing import Any

if sys.platform == "win32":

    def pytest_asyncio_loop_factories(config: Any, item: Any) -> dict[str, Any]:
        _ = config
        if "test_verify_postgres_jsonl" in item.nodeid:
            return {"selector": asyncio.SelectorEventLoop}
        return {"proactor": asyncio.ProactorEventLoop}
