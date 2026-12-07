"""Engendrix command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import sys
import time
from pathlib import Path

from engendrix import __version__
from engendrix.agents.agent import SecurityAgent
from engendrix.llm.client import LLMClient
from engendrix.report.render import render_console_summary, render_markdown
from engendrix.report.store import FindingStore
from engendrix.tools.http import host_of, normalize_url
from engendrix.tools.registry import Context

_SEV_EXIT = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0, "None": 0}


def _print(msg: str = "") -> None:
    try:
        sys.stdout.write(msg + "\n")
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "ascii"
        sys.stdout.write(msg.encode(enc, errors="replace").decode(enc) + "\n")
    sys.stdout.flush()


def _event_printer(verbose: bool):
    def handler(kind: str, data: dict) -> None:
        if kind == "tool_call":
            _print(f"  → {data['name']}({_fmt_args(data['args'])})")
        elif kind == "tool_result" and verbose:
            _print(f"    {data['result'][:300]}")
        elif kind == "message" and data.get("content"):
            _print(f"  💬 {data['content'][:400]}")
    return handler


def _fmt_args(args: dict) -> str:
    return ", ".join(f"{k}={v!r}" for k, v in list(args.items())[:3])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="engendrix",
        description="Engendrix — open-source AI application security testing.",
    )
    p.add_argument("--version", action="version", version=f"engendrix {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run an assessment against a target.")
    g = scan.add_mutually_exclusive_group(required=True)
    g.add_argument("-t", "--target", help="Target URL to assess.")
    g.add_argument("-c", "--code", help="Local source directory to scan (SAST).")
    scan.add_argument("--scope", action="append", default=[],
                      help="Extra in-scope host (repeatable).")
    scan.add_argument("--mode", choices=["passive", "balanced", "deep"],
                      default="balanced", help="Assessment intensity.")
    scan.add_argument("--model", help="LLM model (e.g. gpt-4o, anthropic/claude-...).")
    scan.add_argument("--max-steps", type=int, default=20)
    scan.add_argument("--dry-run", action="store_true",
                      help="Plan actions without sending network traffic.")
    scan.add_argument("-o", "--output", help="Directory for the report (default: engendrix_runs/).")
    scan.add_argument("-v", "--verbose", action="store_true")
    scan.add_argument("--fail-on", choices=list(_SEV_EXIT),
                      help="Exit non-zero if a finding at/above this severity is found (CI).")

    checks = sub.add_parser("checks", help="List the built-in deterministic checks.")
    checks.add_argument("--kind", choices=["web", "code", "all"], default="all")

    web = sub.add_parser("web", help="Start the web UI.")
    web.add_argument("--host", default="0.0.0.0")
    web.add_argument("--port", type=int, default=3000)

    return p


def _run_scan(args: argparse.Namespace) -> int:
    run_name = time.strftime("%Y%m%d-%H%M%S")
    out_root = Path(args.output) if args.output else Path("engendrix_runs")
    run_dir = out_root / run_name
    store = FindingStore(run_dir=run_dir)

    if args.code:
        target = str(Path(args.code).expanduser())
        scope_hosts: set[str] = set()
    else:
        target = normalize_url(args.target)
        scope_hosts = {host_of(target)} | {host_of(normalize_url(s)) for s in args.scope}

    ctx = Context(target=target, findings=store, scope_hosts=scope_hosts,
                  dry_run=args.dry_run)

    _print(f"engendrix {__version__}  ·  run {run_name}")
    _print(f"target: {target}")
    if scope_hosts:
        _print(f"scope:  {', '.join(sorted(scope_hosts))}")

    llm = LLMClient(model=args.model)
    _print(f"engine: {'LLM (' + llm.model + ')' if llm.available else 'offline deterministic'}")
    _print("")

    if args.code:
        # Code target: run SAST directly (no network agent needed).
        from engendrix.tools.builtins import scan_code
        _print("  → scan_code")
        scan_code(ctx, path=target)
        summary = f"Static analysis of {target} complete."
    else:
        agent = SecurityAgent(llm, ctx, max_steps=args.max_steps,
                              on_event=_event_printer(args.verbose))
        result = agent.run(mode=args.mode)
        summary = result.summary or "Assessment complete."

    store.flush()
    report_md = render_markdown(store, target)
    (run_dir / "report.md").write_text(report_md, encoding="utf-8")

    _print("")
    _print("─" * 50)
    _print(summary)
    _print(render_console_summary(store))
    _print(f"report: {run_dir / 'report.md'}")

    if args.fail_on:
        threshold = _SEV_EXIT[args.fail_on]
        worst = _SEV_EXIT.get(store.highest_severity(), 0)
        if worst >= threshold and threshold > 0:
            _print(f"\n✗ Findings at or above {args.fail_on} — failing (CI).")
            return 2
    return 0


def _run_checks(args: argparse.Namespace) -> int:
    from engendrix.tools import code_scan, scanner
    if args.kind in ("web", "all"):
        _print("Web (passive) checks:")
        for _header, meta in scanner._SECURITY_HEADERS.items():
            _print(f"  - {meta[0]}  [{meta[2]}]")
        _print("  - Software version disclosure, insecure cookies, directory "
               "listing, verbose errors, leaked secrets")
    if args.kind in ("code", "all"):
        _print("\nCode (SAST) rules:")
        for r in code_scan._RULES:
            _print(f"  - {r.id}: {r.title}  [{r.severity}]")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Prefer UTF-8 output so severity badges render on any platform.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "checks":
        return _run_checks(args)
    if args.command == "web":
        from engendrix.web import serve
        serve(host=args.host, port=args.port)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
