from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from emulators import (
    ScriptedComplianceWriterModel,
    ScriptedFilingReaderModel,
    ScriptedOrchestratorModel,
)
from langchain_core.language_models.chat_models import BaseChatModel

OPENROUTER_MODEL = "openrouter/free"
# langchain-openrouter==0.3.1 maps `request_timeout` / `timeout` to SDK `timeout_ms`
# (milliseconds, NOT seconds). Setting 60_000 gives a 60-second request timeout.
OPENROUTER_REQUEST_TIMEOUT_MS = 60_000


@dataclass(frozen=True)
class LLMProviderInfo:
    """Public metadata describing one selectable LLM backend."""

    id: str
    label: str
    model: str
    kind: str  # "live" | "mock"
    available: bool
    reason: str | None = None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "model": self.model,
            "kind": self.kind,
            "available": self.available,
            "reason": self.reason,
            "description": self.description,
        }


@dataclass(frozen=True)
class RoleModels:
    """Per-agent chat models instantiated for one provider adapter."""

    orchestrator: BaseChatModel
    filing_reader: BaseChatModel
    compliance_writer: BaseChatModel


class LLMProviderAdapter(ABC):
    """Adapter interface for plugging live or mocked LLM backends into the workbench."""

    @property
    @abstractmethod
    def info(self) -> LLMProviderInfo: ...

    @abstractmethod
    def build_models(self) -> RoleModels: ...


class OpenRouterFreeAdapter(LLMProviderAdapter):
    """Live OpenRouter adapter targeting ``openrouter/free`` via OPENROUTER_API_KEY."""

    PROVIDER_ID = "openrouter-free"

    def __init__(self, *, model: str = OPENROUTER_MODEL) -> None:
        self._model = model

    @property
    def info(self) -> LLMProviderInfo:
        has_key = bool(os.environ.get("OPENROUTER_API_KEY", "").strip())
        return LLMProviderInfo(
            id=self.PROVIDER_ID,
            label=f"OpenRouter · {self._model}",
            model=self._model,
            kind="live",
            available=has_key,
            reason=None if has_key else "OPENROUTER_API_KEY is not set",
            description="Live free-routed model via langchain-openrouter",
        )

    def _build_one(self) -> BaseChatModel:
        if not os.environ.get("OPENROUTER_API_KEY", "").strip():
            raise RuntimeError("OPENROUTER_API_KEY is not set; export it or select Mocked LLM.")
        from langchain_openrouter import ChatOpenRouter

        return ChatOpenRouter(
            model=self._model,
            temperature=0,
            max_retries=2,
            timeout=OPENROUTER_REQUEST_TIMEOUT_MS,
        )

    def build_models(self) -> RoleModels:
        return RoleModels(
            orchestrator=self._build_one(),
            filing_reader=self._build_one(),
            compliance_writer=self._build_one(),
        )


class MockedLLMAdapter(LLMProviderAdapter):
    """Deterministic local mocked LLM adapter (zero network calls, real Kest/PG/MCP)."""

    PROVIDER_ID = "mock"
    MODEL_NAME = "kest-mock-v1"

    @property
    def info(self) -> LLMProviderInfo:
        return LLMProviderInfo(
            id=self.PROVIDER_ID,
            label=f"Mocked LLM · {self.MODEL_NAME}",
            model=self.MODEL_NAME,
            kind="mock",
            available=True,
            description=(
                "Deterministic local mock LLM; runs real Kest policies, PostgreSQL, "
                "and open-websearch MCP tools."
            ),
        )

    def build_models(self) -> RoleModels:
        return RoleModels(
            orchestrator=ScriptedOrchestratorModel(),
            filing_reader=ScriptedFilingReaderModel(),
            compliance_writer=ScriptedComplianceWriterModel(),
        )


class LLMProviderRegistry:
    """Extensible registry mapping provider IDs to ``LLMProviderAdapter`` instances."""

    def __init__(self, adapters: Iterable[LLMProviderAdapter] = ()) -> None:
        self._adapters: dict[str, LLMProviderAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: LLMProviderAdapter) -> None:
        self._adapters[adapter.info.id] = adapter

    def get(self, provider_id: str) -> LLMProviderAdapter:
        adapter = self._adapters.get(provider_id)
        if adapter is None:
            known = ", ".join(self._adapters)
            raise KeyError(f"Unknown LLM provider {provider_id!r}. Available: {known}")
        return adapter

    def list_info(self) -> list[dict[str, Any]]:
        return [adapter.info.to_dict() for adapter in self._adapters.values()]

    def resolve_default(self, mode: str) -> str:
        if mode in ("mock", "scripted"):
            return MockedLLMAdapter.PROVIDER_ID
        if mode == "live":
            adapter = self.get(OpenRouterFreeAdapter.PROVIDER_ID)
            if not adapter.info.available:
                raise RuntimeError("OPENROUTER_API_KEY must be set for --mode live")
            return adapter.info.id
        # mode == "auto": prefer OpenRouter when configured, else Mocked LLM.
        for adapter in self._adapters.values():
            if adapter.info.kind == "live" and adapter.info.available:
                return adapter.info.id
        return MockedLLMAdapter.PROVIDER_ID


def create_default_provider_registry() -> LLMProviderRegistry:
    """Build the default workbench registry (OpenRouter free + local Mocked LLM)."""
    return LLMProviderRegistry([OpenRouterFreeAdapter(), MockedLLMAdapter()])
