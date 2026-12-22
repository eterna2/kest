from __future__ import annotations

import sys
from pathlib import Path

import kest
import kest_runtime
import kest_runtime.stores
import pytest
from kest_runtime.stores.base import PruneResult


def test_kest_reexports_all_runtime_symbols(monkeypatch: pytest.MonkeyPatch) -> None:
    assert kest.__version__ == "2.2.1"
    assert set(kest.__all__) == set(kest_runtime.__all__) | {"__version__"}
    assert kest.PruneResult is PruneResult
    assert kest_runtime.PruneResult is PruneResult
    assert kest_runtime.stores.PruneResult is PruneResult

    for symbol in kest_runtime.__all__:
        assert getattr(kest, symbol) is getattr(kest_runtime, symbol)

    # Verify lazy PostgresCoalescedStore fails cleanly when psycopg is absent
    monkeypatch.delitem(sys.modules, "kest_runtime.stores.postgres_store", raising=False)
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(ImportError, match=r"kest\[postgres\]"):
        _ = kest.PostgresCoalescedStore
    with pytest.raises(ImportError, match=r"kest-runtime\[postgres\]"):
        _ = kest_runtime.PostgresCoalescedStore
    with pytest.raises(ImportError, match=r"kest-runtime\[postgres\]"):
        _ = kest_runtime.stores.PostgresCoalescedStore


def test_kest_py_typed_marker_present() -> None:
    pkg_dir = Path(kest.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()
