"""In-memory + on-disk store of findings for a scan run."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from engendrix.report.cvss import score_vector, severity_for


@dataclass
class Finding:
    title: str
    description: str
    severity: str = "Info"
    cvss_vector: str | None = None
    cvss_score: float = 0.0
    owasp: str | None = None
    cwe: str | None = None
    target: str | None = None
    evidence: str = ""
    remediation: str = ""
    confidence: str = "tentative"  # tentative | firm | confirmed
    tool: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if self.cvss_vector:
            result = score_vector(self.cvss_vector)
            self.cvss_score = result.base_score
            self.cvss_vector = result.vector
            self.severity = result.severity
        elif self.cvss_score:
            self.severity = severity_for(self.cvss_score)


_SEVERITY_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1, "None": 0}


class FindingStore:
    """Collects findings, de-duplicates them, and persists to disk."""

    def __init__(self, run_dir: Path | None = None) -> None:
        self._findings: dict[str, Finding] = {}
        self.run_dir = run_dir

    def add(self, finding: Finding) -> Finding:
        key = self._dedupe_key(finding)
        existing = self._findings.get(key)
        # Keep the higher-severity / higher-confidence instance.
        if existing is None or self._rank(finding) > self._rank(existing):
            finding.id = existing.id if existing else finding.id
            self._findings[key] = finding
        if self.run_dir:
            self.flush()
        return self._findings[key]

    def all(self) -> list[Finding]:
        return sorted(
            self._findings.values(),
            key=lambda f: (_SEVERITY_RANK.get(f.severity, 0), f.cvss_score),
            reverse=True,
        )

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self._findings.values():
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def highest_severity(self) -> str:
        if not self._findings:
            return "None"
        return max(self._findings.values(), key=self._rank).severity

    def flush(self) -> None:
        if not self.run_dir:
            return
        self.run_dir.mkdir(parents=True, exist_ok=True)
        path = self.run_dir / "findings.json"
        path.write_text(
            json.dumps([asdict(f) for f in self.all()], indent=2),
            encoding="utf-8",
        )

    @staticmethod
    def _dedupe_key(f: Finding) -> str:
        return f"{f.title.lower().strip()}::{(f.target or '').lower().strip()}"

    @staticmethod
    def _rank(f: Finding) -> tuple[int, float, int]:
        conf = {"confirmed": 3, "firm": 2, "tentative": 1}.get(f.confidence, 0)
        return (_SEVERITY_RANK.get(f.severity, 0), f.cvss_score, conf)
