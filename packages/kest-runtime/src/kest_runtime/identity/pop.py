from __future__ import annotations

import json
import uuid

import kest_kernel

from kest_runtime.session import SignerConfig


class LocalKeyPopVerifier:
    """Signs short-lived workload `application/kest-pop+jws` tokens locally (zero KMS hop)."""

    def __init__(self, signer: SignerConfig, ttl_seconds: int = 120) -> None:
        self.signer = signer
        self.ttl_seconds = ttl_seconds

    async def sign_pop(
        self,
        agent_id: str,
        aud: str,
        manifest_digest: str,
        request_sha256: str,
        now_utc: int,
    ) -> str:
        payload = {
            "schema_version": "2.0",
            "kid": self.signer.kid,
            "agent_id": agent_id,
            "aud": aud,
            "manifest_digest": manifest_digest,
            "request_sha256": request_sha256,
            "iat": now_utc,
            "exp": now_utc + self.ttl_seconds,
            "jti": f"pop-{uuid.uuid4().hex}",
        }
        return kest_kernel.sign_jws_jcs(
            "application/kest-pop+jws",
            self.signer.kid,
            self.signer.alg,
            self.signer.private_pkcs8_pem,
            json.dumps(payload),
        )
