"""Render findings into Markdown and a short console summary."""

from __future__ import annotations

from engendrix.report.store import FindingStore

_BADGE = {
    "Critical": "🟥",
    "High": "🟧",
    "Medium": "🟨",
    "Low": "🟦",
    "Info": "⬜",
    "None": "⬜",
}


def render_markdown(store: FindingStore, target: str) -> str:
    findings = store.all()
    counts = store.counts()
    lines: list[str] = []
    lines.append("# Engendrix security report\n")
    lines.append(f"**Target:** `{target}`\n")
    lines.append(f"**Findings:** {len(findings)}  ")
    if counts:
        summary = "  ".join(
            f"{_BADGE.get(sev, '')} {sev}: {counts[sev]}"
            for sev in ["Critical", "High", "Medium", "Low", "Info"]
            if sev in counts
        )
        lines.append(summary + "\n")

    if not findings:
        lines.append("\n_No findings reported._\n")
        return "\n".join(lines)

    lines.append("\n## Summary table\n")
    lines.append("| Severity | CVSS | Title | Target |")
    lines.append("|---|---|---|---|")
    for f in findings:
        score = f"{f.cvss_score:.1f}" if f.cvss_score else "-"
        lines.append(
            f"| {_BADGE.get(f.severity, '')} {f.severity} | {score} | {f.title} | `{f.target or '-'}` |"
        )

    lines.append("\n## Details\n")
    for f in findings:
        lines.append(f"### {_BADGE.get(f.severity, '')} {f.title}\n")
        lines.append(f"- **Severity:** {f.severity}"
                     + (f" (CVSS {f.cvss_score:.1f})" if f.cvss_score else ""))
        if f.cvss_vector:
            lines.append(f"- **CVSS vector:** `{f.cvss_vector}`")
        if f.owasp:
            lines.append(f"- **OWASP:** {f.owasp}")
        if f.cwe:
            lines.append(f"- **CWE:** {f.cwe}")
        if f.target:
            lines.append(f"- **Target:** `{f.target}`")
        lines.append(f"- **Confidence:** {f.confidence}")
        if f.tool:
            lines.append(f"- **Detected by:** {f.tool}")
        lines.append(f"\n{f.description}\n")
        if f.evidence:
            lines.append("**Evidence:**\n")
            lines.append(f"```\n{f.evidence.strip()}\n```\n")
        if f.remediation:
            lines.append(f"**Remediation:** {f.remediation}\n")
        lines.append("")
    return "\n".join(lines)


def render_console_summary(store: FindingStore) -> str:
    counts = store.counts()
    if not counts:
        return "No findings."
    parts = [
        f"{_BADGE.get(sev, '')} {counts[sev]} {sev}"
        for sev in ["Critical", "High", "Medium", "Low", "Info"]
        if sev in counts
    ]
    return "  ".join(parts)
