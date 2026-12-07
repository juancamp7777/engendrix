"""The core agent loop: an LLM driving the tool registry until it finishes."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from engendrix.agents.prompts import build_messages
from engendrix.llm.client import LLMClient
from engendrix.tools.registry import Context, get_tools


@dataclass
class AgentResult:
    summary: str
    steps: int
    findings_count: int
    stopped_reason: str
    transcript: list[dict[str, Any]] = field(default_factory=list)


class SecurityAgent:
    def __init__(
        self,
        llm: LLMClient,
        ctx: Context,
        max_steps: int = 20,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.llm = llm
        self.ctx = ctx
        self.max_steps = max_steps
        self.tools = {t.name: t for t in get_tools()}
        self.on_event = on_event or (lambda *_: None)

    def run(self, mode: str = "balanced") -> AgentResult:
        scope = sorted(self.ctx.scope_hosts)
        messages = build_messages(self.ctx.target, scope, mode)
        tool_schemas = [t.schema() for t in self.tools.values()]
        steps = 0
        reason = "max_steps"

        while steps < self.max_steps:
            resp = self.llm.chat(messages, tools=tool_schemas)

            if not resp.tool_calls:
                messages.append({"role": "assistant", "content": resp.content})
                self.on_event("message", {"content": resp.content})
                reason = "no_tool_call"
                break

            messages.append({
                "role": "assistant",
                "content": resp.content or None,
                "tool_calls": [
                    {"id": c.id, "type": "function",
                     "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                    for c in resp.tool_calls
                ],
            })

            for call in resp.tool_calls:
                steps += 1
                self.on_event("tool_call", {"name": call.name, "args": call.arguments})
                tool = self.tools.get(call.name)
                if tool is None:
                    result = json.dumps({"success": False,
                                         "error": f"Unknown tool '{call.name}'"})
                else:
                    try:
                        result = tool(self.ctx, **call.arguments)
                    except TypeError as e:
                        result = json.dumps({"success": False,
                                             "error": f"Bad arguments: {e}"})
                    except Exception as e:
                        result = json.dumps({"success": False,
                                             "error": f"Tool error: {e}"})
                self.on_event("tool_result", {"name": call.name, "result": result})
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "name": call.name, "content": result})

            if self.ctx.scratch.get("finished"):
                reason = "finished"
                break

        return AgentResult(
            summary=self.ctx.scratch.get("summary", ""),
            steps=steps,
            findings_count=len(self.ctx.findings.all()),
            stopped_reason=reason,
            transcript=messages,
        )
