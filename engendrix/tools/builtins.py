"""Agent-facing tools, registered via the lightweight tool registry."""

from __future__ import annotations

import contextlib
import socket
from pathlib import Path

from engendrix.report.store import Finding
from engendrix.tools import code_scan as _code
from engendrix.tools import scanner as _scanner
from engendrix.tools.http import fetch, host_of, normalize_url
from engendrix.tools.registry import Context, err, ok, tool

_TECH_SIGNATURES = {
    "nginx": ["server:nginx"],
    "apache": ["server:apache"],
    "express": ["x-powered-by:express"],
    "php": ["x-powered-by:php", "set-cookie:phpsessid"],
    "asp.net": ["x-powered-by:asp.net", "x-aspnet-version"],
    "django": ["csrftoken", "wsgiserver"],
    "wordpress": ["/wp-content/", "/wp-includes/"],
    "cloudflare": ["server:cloudflare", "cf-ray"],
}


def _in_scope(ctx: Context, url: str) -> bool:
    if not ctx.scope_hosts:
        return True
    return host_of(normalize_url(url)) in ctx.scope_hosts


@tool
def think(thought: str) -> str:
    """Record a private reasoning note before acting. No side effects.

    Use this to plan multi-step work, analyse a previous tool's output, or
    verify you are staying within engagement scope before an action.

    Args:
        thought: The reasoning to record. Must be non-empty.
    """
    if not thought.strip():
        return err("Thought cannot be empty")
    return ok(message="Thought recorded")


@tool
def note(ctx: Context, title: str, content: str) -> str:
    """Save a persistent note (recon data, credentials found, hypotheses).

    Args:
        title: Short label for the note.
        content: The note body.
    """
    notes = ctx.scratch.setdefault("notes", {})
    notes[title] = content
    return ok(message=f"Note '{title}' saved", total_notes=len(notes))


@tool
def http_request(
    ctx: Context,
    url: str,
    method: str = "GET",
    body: str = "",
) -> str:
    """Send a single HTTP request to an in-scope URL and return the response.

    Redirects are NOT followed, so you can inspect 3xx status and Location.

    Args:
        url: Absolute URL to request.
        method: HTTP method (GET, POST, ...).
        body: Optional request body.
    """
    url = normalize_url(url)
    if not _in_scope(ctx, url):
        return err(f"{host_of(url)} is out of scope", scope=sorted(ctx.scope_hosts))
    if ctx.dry_run:
        return ok(dry_run=True, note="Request not sent (dry-run mode).")
    resp = fetch(url, method=method, body=body or None)
    if not resp.ok:
        return err(resp.error or "request failed", url=url)
    return ok(
        status=resp.status,
        reason=resp.reason,
        headers=resp.headers,
        body_preview=resp.body[:2000],
        body_length=len(resp.body),
    )


@tool
def recon_target(ctx: Context, url: str) -> str:
    """Fingerprint a target: resolve DNS, read headers and detect technologies.

    Args:
        url: Target URL or hostname.
    """
    url = normalize_url(url)
    host = host_of(url)
    if not _in_scope(ctx, url):
        return err(f"{host} is out of scope")

    ip = None
    with contextlib.suppress(OSError):
        ip = socket.gethostbyname(host)

    if ctx.dry_run:
        return ok(host=host, ip=ip, dry_run=True)

    resp = fetch(url)
    if not resp.ok:
        return err(resp.error or "unreachable", host=host, ip=ip)

    haystack = (
        "\n".join(f"{k}:{v}" for k, v in resp.headers.items()) + "\n" + resp.body[:5000]
    ).lower()
    tech = [name for name, sigs in _TECH_SIGNATURES.items()
            if any(sig in haystack for sig in sigs)]

    ctx.scratch.setdefault("recon", {})[host] = {"ip": ip, "tech": tech}
    return ok(
        host=host, ip=ip, status=resp.status,
        technologies=tech,
        server=resp.headers.get("server"),
        title=_extract_title(resp.body),
    )


def _extract_title(body: str) -> str | None:
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:120] if m else None


@tool
def passive_scan(ctx: Context, url: str) -> str:
    """Run passive security checks on a URL and auto-file any findings.

    Checks security headers, cookie flags, banner disclosure, directory
    listing, verbose errors and leaked secrets. Sends no attack payloads.

    Args:
        url: Target URL to scan.
    """
    url = normalize_url(url)
    if not _in_scope(ctx, url):
        return err(f"{host_of(url)} is out of scope")
    if ctx.dry_run:
        return ok(dry_run=True, checks=[])
    resp = fetch(url)
    if not resp.ok:
        return err(resp.error or "unreachable", url=url)

    checks = _scanner.scan_response(resp)
    reported = []
    for c in checks:
        f = ctx.findings.add(Finding(
            title=c.title, description=c.description, severity=c.severity,
            cvss_vector=c.cvss_vector, owasp=c.owasp, cwe=c.cwe,
            target=url, evidence=c.evidence, remediation=c.remediation,
            confidence="firm", tool="passive_scan",
        ))
        reported.append({"title": f.title, "severity": f.severity, "cvss": f.cvss_score})
    return ok(url=url, findings_count=len(reported), findings=reported)


@tool
def scan_code(ctx: Context, path: str) -> str:
    """Statically scan a local source directory for insecure patterns (SAST).

    Args:
        path: Filesystem path to the code to scan.
    """
    root = Path(path).expanduser()
    if not root.exists():
        return err(f"Path does not exist: {path}")
    hits = _code.scan_path(root)
    reported = []
    for h in hits:
        f = ctx.findings.add(Finding(
            title=h.rule.title, description=h.rule.title,
            severity=h.rule.severity, cvss_vector=h.rule.cvss_vector,
            owasp=h.rule.owasp, cwe=h.rule.cwe,
            target=f"{h.file}:{h.line}", evidence=h.snippet,
            remediation=h.rule.remediation, confidence="tentative",
            tool=f"scan_code:{h.rule.id}",
        ))
        reported.append({"rule": h.rule.id, "file": h.file, "line": h.line,
                         "severity": f.severity})
    return ok(path=str(root), hits=len(reported), findings=reported)


@tool
def report_finding(
    ctx: Context,
    title: str,
    description: str,
    cvss_vector: str = "",
    severity: str = "Info",
    target: str = "",
    evidence: str = "",
    remediation: str = "",
    owasp: str = "",
    cwe: str = "",
    confidence: str = "firm",
) -> str:
    """File a validated vulnerability finding into the report.

    Provide a CVSS v3.1 vector when possible; the severity is derived from it.

    Args:
        title: Short finding title.
        description: What the issue is and its impact.
        cvss_vector: CVSS v3.1 vector string (e.g. 'CVSS:3.1/AV:N/...').
        severity: Used only if no CVSS vector is given.
        target: Affected URL / endpoint / file.
        evidence: Proof (request/response snippet, payload, output).
        remediation: How to fix it.
        owasp: OWASP Top 10 category.
        cwe: CWE identifier.
        confidence: tentative | firm | confirmed.
    """
    try:
        f = ctx.findings.add(Finding(
            title=title, description=description,
            cvss_vector=cvss_vector or None, severity=severity,
            target=target or ctx.target, evidence=evidence,
            remediation=remediation, owasp=owasp or None, cwe=cwe or None,
            confidence=confidence, tool="agent",
        ))
    except ValueError as e:
        return err(f"Invalid CVSS vector: {e}")
    return ok(finding_id=f.id, severity=f.severity, cvss=f.cvss_score)


@tool
def list_findings(ctx: Context) -> str:
    """List all findings filed so far in this run."""
    return ok(
        total=len(ctx.findings.all()),
        counts=ctx.findings.counts(),
        findings=[{"id": f.id, "title": f.title, "severity": f.severity,
                   "cvss": f.cvss_score, "target": f.target}
                  for f in ctx.findings.all()],
    )


@tool
def finish(ctx: Context, summary: str) -> str:
    """Conclude the assessment with a short summary. Ends the agent loop.

    Args:
        summary: Executive summary of what was tested and found.
    """
    ctx.scratch["finished"] = True
    ctx.scratch["summary"] = summary
    return ok(message="Assessment complete", summary=summary)
