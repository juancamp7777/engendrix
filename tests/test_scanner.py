from engendrix.tools.http import HttpResponse
from engendrix.tools.scanner import scan_response


def _resp(headers=None, body="", status=200):
    return HttpResponse(url="https://example.com", status=status, reason="OK",
                        headers=headers or {}, body=body)


def test_missing_security_headers_flagged():
    checks = scan_response(_resp())
    titles = {c.title for c in checks}
    assert any("Strict Transport Security" in t for t in titles)
    assert any("Content-Security-Policy" in t for t in titles)


def test_hardened_response_has_fewer_findings():
    hardened = _resp(headers={
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
    })
    bare = _resp()
    assert len(scan_response(hardened)) < len(scan_response(bare))


def test_directory_listing_detected():
    checks = scan_response(_resp(body="<title>Index of /uploads</title>"))
    assert any("Directory listing" in c.title for c in checks)


def test_insecure_cookie_flagged():
    checks = scan_response(_resp(headers={"set-cookie": "session=abc; Path=/"}))
    assert any("Cookie set without" in c.title for c in checks)


def test_leaked_aws_key_is_high():
    checks = scan_response(_resp(body="key = AKIAIOSFODNN7EXAMPLE end"))
    aws = [c for c in checks if "AWS" in c.title or "access key" in c.title.lower()]
    assert aws and aws[0].severity == "High"


def test_failed_response_yields_nothing():
    r = HttpResponse(url="x", status=0, reason="", headers={}, body="", error="boom")
    assert scan_response(r) == []
