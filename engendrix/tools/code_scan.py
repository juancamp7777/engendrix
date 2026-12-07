"""Lightweight static analysis (SAST) via vetted regex rules.

Scans a source tree for common insecure patterns. Deterministic and offline;
intended as a fast first pass that an agent (or a human) can then confirm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_CODE_EXT = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".rb", ".go",
    ".cs", ".c", ".cpp", ".sh", ".yml", ".yaml", ".env", ".ini", ".cfg",
}
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__",
              ".mypy_cache", ".ruff_cache", "vendor", "site-packages"}
_MAX_FILE_BYTES = 1_000_000


@dataclass
class Rule:
    id: str
    title: str
    pattern: re.Pattern[str]
    severity: str
    cvss_vector: str | None
    owasp: str | None
    cwe: str
    remediation: str
    langs: set[str] | None = None  # None = all


_RULES: list[Rule] = [
    Rule("py-eval", "Use of eval()/exec() on dynamic input",
         re.compile(r"\b(eval|exec)\s*\("), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "A03:2021 - Injection", "CWE-95",
         "Avoid eval/exec; use safe parsers (ast.literal_eval, JSON).",
         {".py"}),
    Rule("py-subprocess-shell", "subprocess with shell=True",
         re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"), "High",
         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
         "A03:2021 - Injection", "CWE-78",
         "Pass args as a list and avoid shell=True to prevent command injection.",
         {".py"}),
    Rule("py-yaml-load", "Unsafe yaml.load()",
         re.compile(r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "A08:2021 - Software and Data Integrity Failures", "CWE-502",
         "Use yaml.safe_load() to prevent arbitrary object construction.",
         {".py"}),
    Rule("py-pickle", "Deserialization of untrusted data with pickle",
         re.compile(r"\bpickle\.loads?\s*\("), "Medium",
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "A08:2021 - Software and Data Integrity Failures", "CWE-502",
         "Never unpickle untrusted data; use JSON or a safe schema.",
         {".py"}),
    Rule("md5-sha1", "Weak hash algorithm (MD5/SHA1)",
         re.compile(r"\b(md5|sha1)\s*\(", re.IGNORECASE), "Low",
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
         "A02:2021 - Cryptographic Failures", "CWE-327",
         "Use SHA-256+ for integrity and bcrypt/argon2 for passwords.",
         None),
    Rule("sql-fstring", "Possible SQL injection via string formatting",
         re.compile(r"(execute|query)\s*\(\s*[f\"'].*(SELECT|INSERT|UPDATE|DELETE).*(\{|%|\+)",
                    re.IGNORECASE), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
         "A03:2021 - Injection", "CWE-89",
         "Use parameterised queries / prepared statements.",
         None),
    Rule("hardcoded-secret", "Hard-coded secret or credential",
         re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"),
         "Medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
         "A07:2021 - Identification and Authentication Failures", "CWE-798",
         "Load secrets from environment variables or a secrets manager.",
         None),
    Rule("aws-key", "AWS access key id in source",
         re.compile(r"AKIA[0-9A-Z]{16}"), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
         "A07:2021 - Identification and Authentication Failures", "CWE-798",
         "Rotate the key immediately and remove it from version control.",
         None),
    Rule("private-key", "Private key committed to source",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
         "A02:2021 - Cryptographic Failures", "CWE-321",
         "Remove the key, rotate it, and store keys outside the repo.",
         None),
    Rule("tls-verify-off", "TLS certificate verification disabled",
         re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE"),
         "Medium", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
         "A02:2021 - Cryptographic Failures", "CWE-295",
         "Enable certificate verification for all TLS connections.",
         None),
    Rule("js-dangerous-html", "React dangerouslySetInnerHTML with variable",
         re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html:\s*[^}'\"]+\}"),
         "Medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
         "A03:2021 - Injection", "CWE-79",
         "Sanitise HTML (e.g. DOMPurify) before rendering it.",
         {".js", ".jsx", ".ts", ".tsx"}),
    Rule("js-eval", "Use of eval() in JavaScript",
         re.compile(r"\beval\s*\("), "High",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
         "A03:2021 - Injection", "CWE-95",
         "Avoid eval(); use JSON.parse or explicit logic.",
         {".js", ".jsx", ".ts", ".tsx"}),
]


@dataclass
class CodeHit:
    rule: Rule
    file: str
    line: int
    snippet: str


def _iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in root.rglob("*"):
        if p.is_dir():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in _CODE_EXT:
            continue
        try:
            if p.stat().st_size > _MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(p)
    return files


def scan_path(root: Path, max_hits: int = 500) -> list[CodeHit]:
    hits: list[CodeHit] = []
    for path in _iter_files(root):
        suffix = path.suffix.lower()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for rule in _RULES:
            if rule.langs is not None and suffix not in rule.langs:
                continue
            for i, line in enumerate(lines, 1):
                if len(line) > 2000:
                    continue
                if rule.pattern.search(line):
                    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
                    hits.append(CodeHit(rule, rel, i, line.strip()[:200]))
                    if len(hits) >= max_hits:
                        return hits
    return hits
