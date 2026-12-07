# Engendrix 🦂

**Open-source, AI-driven application security testing — lightweight, Docker-free, and useful even with zero API credits.**

Engendrix is an autonomous security-testing agent inspired by [Strix](https://github.com/usestrix/strix).
It points a toolbox of pentesting capabilities (recon, passive scanning, HTTP probing, static
analysis) at a target, validates issues with evidence, and produces a CVSS-scored report.

Unlike heavyweight pentest agents, Engendrix:

- **Needs no Docker and no cloud.** It runs as a plain Python package.
- **Works offline.** The deterministic scanners (web misconfig + SAST) run with **no LLM and no API key**, so you get value immediately. Add a key only when you want fully autonomous, reasoning-driven testing.
- **Has a zero-dependency core.** The engine uses only the Python standard library. LLM support (`litellm`) is an *optional* extra.
- **Is model-agnostic.** OpenAI, Anthropic, Google, OpenRouter, Ollama — any model LiteLLM speaks, via one `--model` flag.
- **Is trivially extensible.** Tools are just decorated Python functions registered automatically.

> ⚠️ **Authorized use only.** Engendrix actively probes its targets. Only run it against systems you
> own or have **explicit written permission** to test. You are responsible for staying in scope.

---

## Install

```bash
git clone https://github.com/juancampos77774444/engendrix.git
cd engendrix
pip install -e .            # core only (stdlib) — offline scanners work now
pip install -e ".[llm]"     # add autonomous LLM-driven testing
```

Requires Python 3.10+.

## Quick start

Scan a live URL (works with no API key — runs the deterministic passive checks):

```bash
engendrix scan --target https://example.com
```

Statically analyze a local codebase (SAST):

```bash
engendrix scan --code ./my-app
```

Fully autonomous assessment with an LLM:

```bash
export ENGENDRIX_API_KEY=sk-...        # or OPENAI_API_KEY
engendrix scan --target https://staging.example.com --model gpt-4o --mode deep
```

Use it in CI — fail the build when something serious is found:

```bash
engendrix scan --code . --fail-on High
```

List every built-in check:

```bash
engendrix checks
```

Reports are written to `engendrix_runs/<timestamp>/` as both `findings.json` and `report.md`.

## What it checks

**Web (passive, no payloads):** missing HSTS / CSP / `X-Content-Type-Options` / clickjacking
protection, insecure cookie flags, software-version disclosure, directory listing, verbose
error/stack-trace leakage, and secrets leaked in responses.

**Code (SAST):** `eval`/`exec`, `shell=True`, unsafe `yaml.load`/`pickle`, string-built SQL,
weak hashes, disabled TLS verification, `dangerouslySetInnerHTML`, hard-coded secrets, AWS keys
and committed private keys — mapped to OWASP Top 10 and CWE.

Findings are scored with a real **CVSS v3.1** base-metric implementation (validated against the
FIRST.org reference calculator).

## How it works

```mermaid
flowchart LR
    CLI[CLI] --> Agent[Security Agent loop]
    Agent <--> LLM[LLM client\nLiteLLM / offline]
    Agent --> Tools[Tool registry]
    Tools --> Recon[recon_target]
    Tools --> Passive[passive_scan]
    Tools --> Http[http_request]
    Tools --> Sast[scan_code]
    Tools --> Report[report_finding]
    Report --> Store[Finding store\nCVSS + dedupe]
    Store --> MD[report.md / findings.json]
```

1. The CLI builds a scoped `Context` (target + in-scope hosts).
2. The agent loop asks the LLM which tool to call, runs it, feeds the result back, and repeats.
3. Tools enforce scope, gather evidence, and file findings.
4. Findings are de-duplicated, CVSS-scored, and rendered to Markdown + JSON.
5. With no API key, a deterministic planner drives the passive scanners instead of an LLM.

## Project layout

```
engendrix/
├── agents/     # agent loop + prompts
├── llm/        # provider-agnostic chat client (LiteLLM optional)
├── tools/      # tool registry + recon/http/scanner/code_scan/report tools
└── report/     # CVSS v3.1, finding store, Markdown rendering
```

## Extending

Add a tool by decorating a function — it is registered and exposed to the LLM automatically:

```python
from engendrix.tools.registry import tool, Context, ok

@tool
def check_robots(ctx: Context, url: str) -> str:
    """Fetch /robots.txt and report disallowed paths."""
    ...
    return ok(paths=[...])
```

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check engendrix tests
```

## Credits & license

Inspired by the design of [usestrix/strix](https://github.com/usestrix/strix). Engendrix is an
independent reimplementation, not affiliated with Strix.

Licensed under the [Apache License 2.0](LICENSE).
