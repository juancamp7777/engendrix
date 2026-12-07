"""Passive web security checks.

These run against a live HTTP response and flag common misconfigurations
without sending any attack payloads. They are deterministic and need no LLM,
which makes engendrix useful even with zero API credits configured.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from engendrix.tools.http import HttpResponse


@dataclass
class Check:
    title: str
    description: str
    severity: str
    cvss_vector: str | None
    owasp: str | None
    cwe: str | None
    remediation: str
    evidence: str


_SECURITY_HEADERS = {
    "strict-transport-security": (
        "Missing HTTP Strict Transport Security (HSTS)",
        "The response does not set 'Strict-Transport-Security', so browsers may "
        "connect over plaintext HTTP and be exposed to downgrade / MITM attacks.",
        "Low",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "A05:2021 - Security Misconfiguration",
        "CWE-319",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    "content-security-policy": (
        "Missing Content-Security-Policy",
        "No Content-Security-Policy header is set. CSP is a key defence-in-depth "
        "control that limits the impact of XSS and content-injection flaws.",
        "Low",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "A05:2021 - Security Misconfiguration",
        "CWE-1021",
        "Define a restrictive Content-Security-Policy appropriate to the app.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options",
        "Without 'X-Content-Type-Options: nosniff', browsers may MIME-sniff "
        "responses and execute them as an unexpected content type.",
        "Info",
        None,
        "A05:2021 - Security Misconfiguration",
        "CWE-16",
        "Add 'X-Content-Type-Options: nosniff'.",
    ),
    "x-frame-options": (
        "Missing clickjacking protection",
        "Neither 'X-Frame-Options' nor a CSP 'frame-ancestors' directive was "
        "found, so the page may be framed by a malicious site (clickjacking).",
        "Low",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "A05:2021 - Security Misconfiguration",
        "CWE-1021",
        "Add 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive.",
    ),
}

_SERVER_BANNER = re.compile(r"\d+\.\d+")
_DIR_LISTING = re.compile(r"<title>Index of /|Directory listing for", re.IGNORECASE)
_STACKTRACE = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"java\.lang\.[A-Za-z.]+Exception|"
    r"Warning: .* in .*\.php on line|"
    r"System\.[A-Za-z.]+Exception|"
    r"ORA-\d{5}|"
    r"SQLSTATE\[)",
)
_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
]


def scan_response(resp: HttpResponse) -> list[Check]:
    checks: list[Check] = []
    if not resp.ok or resp.status == 0:
        return checks
    h = resp.headers

    # 1. Security headers
    for header, meta in _SECURITY_HEADERS.items():
        present = header in h
        if header == "x-frame-options" and "content-security-policy" in h:
            present = present or "frame-ancestors" in h["content-security-policy"].lower()
        if not present:
            title, desc, sev, vec, owasp, cwe, fix = meta
            checks.append(Check(title, desc, sev, vec, owasp, cwe, fix,
                                evidence=f"Response headers for {resp.url} did not include '{header}'."))

    # 2. Verbose Server / X-Powered-By banners
    for banner in ("server", "x-powered-by"):
        value = h.get(banner, "")
        if value and _SERVER_BANNER.search(value):
            checks.append(Check(
                title=f"Software version disclosed in '{banner}' header",
                description=f"The '{banner}' header reveals '{value}', which helps "
                            "attackers target known vulnerabilities for that version.",
                severity="Info", cvss_vector=None,
                owasp="A05:2021 - Security Misconfiguration", cwe="CWE-200",
                remediation=f"Suppress or genericise the '{banner}' header.",
                evidence=f"{banner}: {value}",
            ))

    # 3. Insecure cookies
    set_cookie = h.get("set-cookie", "")
    if set_cookie:
        flags = set_cookie.lower()
        missing = [f for f in ("secure", "httponly") if f not in flags]
        if missing:
            checks.append(Check(
                title="Cookie set without " + " and ".join(missing) + " flag(s)",
                description="A Set-Cookie response is missing hardening flags, which "
                            "can expose session tokens to theft via XSS or plaintext links.",
                severity="Low",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                owasp="A05:2021 - Security Misconfiguration", cwe="CWE-614",
                remediation="Set 'Secure', 'HttpOnly' and 'SameSite' on sensitive cookies.",
                evidence=f"set-cookie: {set_cookie[:200]}",
            ))

    # 4. Directory listing
    if _DIR_LISTING.search(resp.body):
        checks.append(Check(
            title="Directory listing enabled",
            description="The server returned an auto-generated directory index, "
                        "exposing file names that should not be public.",
            severity="Medium",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            owasp="A05:2021 - Security Misconfiguration", cwe="CWE-548",
            remediation="Disable automatic directory indexing on the web server.",
            evidence=resp.body[:200],
        ))

    # 5. Stack traces / verbose errors
    m = _STACKTRACE.search(resp.body)
    if m:
        checks.append(Check(
            title="Verbose error / stack trace disclosed",
            description="The response contains a server stack trace or framework "
                        "error, leaking internal paths and technology details.",
            severity="Low",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            owasp="A05:2021 - Security Misconfiguration", cwe="CWE-209",
            remediation="Return generic error pages and log details server-side only.",
            evidence=resp.body[max(0, m.start() - 20): m.start() + 120],
        ))

    # 6. Secrets leaked in body
    for pattern, label in _SECRET_PATTERNS:
        sm = pattern.search(resp.body)
        if sm:
            checks.append(Check(
                title=f"Possible {label} exposed in response",
                description=f"A string matching a {label} pattern was found in the "
                            "response body. Exposed credentials may allow account takeover.",
                severity="High",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                owasp="A07:2021 - Identification and Authentication Failures",
                cwe="CWE-798",
                remediation="Rotate the exposed secret and remove it from responses.",
                evidence=sm.group(0)[:40] + "…",
            ))

    return checks
