from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SignerConfig:
    kid: str
    alg: str
    private_pkcs8_pem: str
    issuer_id: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str = ""
    parameters: dict[str, object] = field(default_factory=dict)


@dataclass
class KestSession:
    session_id: str
    scope_id: str = "root"
    frozen_tools: tuple[ToolSpec, ...] | None = None
    trace_id: str | None = None
    pinned_manifest_digest: str | None = None
