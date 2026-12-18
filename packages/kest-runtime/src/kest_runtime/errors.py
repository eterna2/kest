from __future__ import annotations

from typing import Literal

from kest_kernel import DenialCode


class KestDeniedError(Exception):
    """Fail-closed policy/protocol denial raised to host callers."""

    llm_message: Literal["CAPABILITY_UNAVAILABLE"] = "CAPABILITY_UNAVAILABLE"

    def __init__(
        self,
        code: DenialCode,
        entry_id: str,
        trace_id: str,
        detail: str = "",
    ) -> None:
        self.code = code
        self.entry_id = entry_id
        self.trace_id = trace_id
        self.detail = detail
        super().__init__(f"{code.value} (entry_id={entry_id}, trace_id={trace_id})")


def parse_kernel_value_error(
    exc: ValueError,
    *,
    fallback: DenialCode = DenialCode.MANIFEST_SIGNATURE_INVALID,
) -> tuple[DenialCode, str]:
    """Extract a closed DenialCode from a ValueError raised by `kest_kernel`."""
    raw = str(exc)
    prefix, sep, rest = raw.partition(":")
    if sep:
        candidate = prefix.strip()
        try:
            return DenialCode.from_str(candidate), rest.strip()
        except ValueError:
            pass
    return fallback, raw
