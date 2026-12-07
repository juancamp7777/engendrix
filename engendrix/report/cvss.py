"""CVSS v3.1 base score calculator.

A small, dependency-free implementation of the CVSS v3.1 base metric
equation (FIRST.org specification). Used to score findings consistently.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

# Metric weight tables (CVSS v3.1 spec, section 7.4)
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_VALID = {
    "AV": set(_AV),
    "AC": set(_AC),
    "PR": set(_PR_UNCHANGED),
    "UI": set(_UI),
    "S": {"U", "C"},
    "C": set(_CIA),
    "I": set(_CIA),
    "A": set(_CIA),
}
_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


@dataclass(frozen=True)
class CvssResult:
    base_score: float
    severity: str
    vector: str


def _roundup(value: float) -> float:
    """Round up to one decimal, per the CVSS v3.1 Appendix A definition."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_for(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS vector string into a metric dict, validating each metric."""
    raw = vector.strip()
    if raw.upper().startswith("CVSS:3.1/") or raw.upper().startswith("CVSS:3.0/"):
        raw = raw.split("/", 1)[1]
    metrics: dict[str, str] = {}
    for part in raw.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"Malformed metric '{part}' in CVSS vector")
        key, val = part.split(":", 1)
        key, val = key.strip().upper(), val.strip().upper()
        if key in _VALID and val not in _VALID[key]:
            raise ValueError(f"Invalid value '{val}' for metric '{key}'")
        metrics[key] = val
    missing = [m for m in _ORDER if m not in metrics]
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {', '.join(missing)}")
    return metrics


def score_vector(vector: str) -> CvssResult:
    """Compute the CVSS v3.1 base score from a vector string."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    iss = 1 - ((1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]]))
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss

    pr = _PR_CHANGED[m["PR"]] if scope_changed else _PR_UNCHANGED[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]

    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))

    canonical = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _ORDER)
    return CvssResult(base_score=base, severity=severity_for(base), vector=canonical)
