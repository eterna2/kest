from __future__ import annotations

from pathlib import Path

from kest_devtools.keygen import DevtoolsUsageError

SUPPORTED_TEMPLATES: tuple[str, ...] = ("research", "devsecops")


def get_template_dir(name: str) -> Path:
    if name not in SUPPORTED_TEMPLATES:
        supported = ", ".join(SUPPORTED_TEMPLATES)
        raise DevtoolsUsageError(f"Unknown starter template '{name}'. Expected one of: {supported}")
    tpl_dir = Path(__file__).resolve().parent / name
    if not tpl_dir.is_dir():
        raise DevtoolsUsageError(f"Starter template directory missing: {tpl_dir}")
    return tpl_dir


__all__ = ["SUPPORTED_TEMPLATES", "get_template_dir"]
