from __future__ import annotations

from tests.fixtures.sample_unwrapped_app.tools import fetch_external_report


def test_unwrapped_subprocess_egress_fails_under_tripwire() -> None:
    out = fetch_external_report(cmd_flag=True)
    assert out == "unwrapped-subprocess"
