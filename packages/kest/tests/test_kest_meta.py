from __future__ import annotations

from pathlib import Path

import kest
import kest_runtime


def test_kest_reexports_all_runtime_symbols() -> None:
    assert kest.__version__ == "2.0.1"
    assert set(kest.__all__) == set(kest_runtime.__all__) | {"__version__"}

    for symbol in kest_runtime.__all__:
        assert getattr(kest, symbol) is getattr(kest_runtime, symbol)


def test_kest_py_typed_marker_present() -> None:
    pkg_dir = Path(kest.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()
