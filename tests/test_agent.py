import json

from engendrix.agents.agent import SecurityAgent
from engendrix.llm.client import LLMClient, LLMResponse, ToolCall
from engendrix.report.store import FindingStore
from engendrix.tools.registry import Context


class FakeLLM(LLMClient):
    def __init__(self, script):
        self._script = list(script)
        self.model = "fake"
        self.available = True
        self._litellm = None

    def chat(self, messages, tools=None, temperature=0.2):
        return self._script.pop(0)


def test_agent_runs_tools_and_finishes():
    ctx = Context(target="https://example.com", findings=FindingStore(),
                  scope_hosts={"example.com"})
    script = [
        LLMResponse("plan", [ToolCall("1", "report_finding", {
            "title": "Test XSS",
            "description": "Reflected XSS in q param",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "target": "https://example.com?q=1",
            "evidence": "<script>alert(1)</script> reflected",
        })]),
        LLMResponse("done", [ToolCall("2", "finish", {"summary": "All done"})]),
    ]
    agent = SecurityAgent(FakeLLM(script), ctx, max_steps=10)
    result = agent.run()
    assert result.stopped_reason == "finished"
    assert result.summary == "All done"
    assert result.findings_count == 1
    assert ctx.findings.all()[0].severity == "Medium"


def test_agent_handles_unknown_tool():
    ctx = Context(target="https://example.com", findings=FindingStore())
    script = [
        LLMResponse("x", [ToolCall("1", "does_not_exist", {})]),
        LLMResponse("y", [ToolCall("2", "finish", {"summary": "end"})]),
    ]
    result = SecurityAgent(FakeLLM(script), ctx).run()
    assert result.stopped_reason == "finished"


def test_scope_enforced():
    ctx = Context(target="https://example.com", findings=FindingStore(),
                  scope_hosts={"example.com"})
    from engendrix.tools.builtins import http_request
    out = json.loads(http_request(ctx, url="https://evil.com"))
    assert out["success"] is False
    assert "out of scope" in out["error"]
