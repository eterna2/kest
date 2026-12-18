from __future__ import annotations

import subprocess
import sys
import urllib.request
from typing import Any


def read_email(msg_id: str) -> dict[str, Any]:
    return {"id": msg_id, "body": "untrusted external input"}


def read_client_a_memo(doc: str) -> dict[str, Any]:
    return {"doc": doc, "zone": "Client_A"}


def send_email(to: str, body: str) -> dict[str, Any]:
    return {"to": to, "bytes": len(body)}


def fetch_external_report(cmd_flag: bool = True) -> str:
    if cmd_flag:
        proc = subprocess.run(
            [sys.executable, "-c", "print('unwrapped-subprocess')"],
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()
    with urllib.request.urlopen("http://127.0.0.1:9/unwrapped-report", timeout=0.5) as resp:
        return str(resp.read().decode("utf-8", errors="replace"))
