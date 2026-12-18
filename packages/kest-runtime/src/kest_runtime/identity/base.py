from __future__ import annotations

from typing import Protocol


class IdentityVerifier(Protocol):
    async def sign_pop(
        self,
        agent_id: str,
        aud: str,
        manifest_digest: str,
        request_sha256: str,
        now_utc: int,
    ) -> str: ...
