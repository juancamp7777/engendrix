"""Provider-agnostic chat client.

Uses LiteLLM when installed (supports OpenAI, Anthropic, Google, OpenRouter,
Ollama, etc. via a single ``model`` string). When LiteLLM or an API key is
unavailable, falls back to an offline planner so the core still runs and the
deterministic scanners remain usable.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient:
    def __init__(self, model: str | None = None, api_key: str | None = None) -> None:
        self.model = model or os.getenv("ENGENDRIX_MODEL", "gpt-4o-mini")
        self.api_key = api_key or os.getenv("ENGENDRIX_API_KEY") or os.getenv("OPENAI_API_KEY")
        self._litellm = None
        self.available = self._init_backend()

    def _init_backend(self) -> bool:
        if not self.api_key:
            return False
        try:
            import litellm  # type: ignore

            litellm.drop_params = True
            self._litellm = litellm
            return True
        except ImportError:
            return False

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
    ) -> LLMResponse:
        if not self.available:
            return _offline_plan(messages)
        assert self._litellm is not None
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "api_key": self.api_key,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        resp = self._litellm.completion(**kwargs)
        msg = resp.choices[0].message
        calls: list[ToolCall] = []
        for tc in getattr(msg, "tool_calls", None) or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
        return LLMResponse(content=msg.content or "", tool_calls=calls)


def _offline_plan(messages: list[dict[str, Any]]) -> LLMResponse:
    """A deterministic fallback 'plan' when no LLM backend is configured.

    It drives the built-in passive scanners against the target so engendrix
    produces useful output with zero API credits, then finishes.
    """
    state = next((m for m in reversed(messages) if m.get("role") == "system"), {})
    target = ""
    for m in messages:
        if m.get("role") == "user" and "TARGET:" in str(m.get("content", "")):
            target = str(m["content"]).split("TARGET:", 1)[1].strip().splitlines()[0]
            break

    step = sum(1 for m in messages if m.get("role") == "tool")
    _ = state
    plan = [
        ToolCall("c1", "recon_target", {"url": target}),
        ToolCall("c2", "passive_scan", {"url": target}),
    ]
    if step < len(plan):
        call = plan[step]
        return LLMResponse(content=f"[offline] step {step + 1}", tool_calls=[call])
    return LLMResponse(
        content="[offline] Deterministic scan complete.",
        tool_calls=[ToolCall("cf", "finish",
                             {"summary": "Offline passive scan completed. "
                                         "Configure an API key for autonomous testing."})],
    )
