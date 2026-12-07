import pytest

from engendrix.report.cvss import score_vector, severity_for


def test_known_vectors():
    # Reference scores from the FIRST.org CVSS v3.1 calculator.
    cases = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "Critical"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": (7.5, "High"),
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": (3.1, "Low"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "None"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "Medium"),
    }
    for vector, (score, sev) in cases.items():
        result = score_vector(vector)
        assert result.base_score == pytest.approx(score), vector
        assert result.severity == sev


def test_vector_normalized():
    r = score_vector("av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h")
    assert r.vector.startswith("CVSS:3.1/")


def test_invalid_vector():
    with pytest.raises(ValueError):
        score_vector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(ValueError):
        score_vector("CVSS:3.1/AV:N")  # missing metrics


def test_severity_boundaries():
    assert severity_for(0) == "None"
    assert severity_for(3.9) == "Low"
    assert severity_for(4.0) == "Medium"
    assert severity_for(6.9) == "Medium"
    assert severity_for(7.0) == "High"
    assert severity_for(8.9) == "High"
    assert severity_for(9.0) == "Critical"
