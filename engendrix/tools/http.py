"""Minimal HTTP client used by the recon and scanning tools.

Uses the standard library only (urllib) so the core has no hard network
dependency. Redirects are not followed automatically so scanners can inspect
3xx responses and ``Location`` headers.
"""

from __future__ import annotations

import contextlib
import gzip
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

USER_AGENT = "engendrix/0.1 (+https://github.com/)"
DEFAULT_TIMEOUT = 15


@dataclass
class HttpResponse:
    url: str
    status: int
    reason: str
    headers: dict[str, str]
    body: str
    error: str | None = None
    history: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None


def _decode_body(raw: bytes, headers: dict[str, str]) -> str:
    if headers.get("content-encoding", "").lower() == "gzip":
        with contextlib.suppress(OSError):
            raw = gzip.decompress(raw)
    return raw.decode("utf-8", errors="replace")


def fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = 512_000,
    verify_tls: bool = True,
) -> HttpResponse:
    """Perform a single HTTP request and return the response (no redirect follow)."""
    req_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        req_headers.update(headers)

    data = body.encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method.upper(), headers=req_headers)

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: object, **kwargs: object) -> None:
            return None

    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(request, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(max_bytes)
            return HttpResponse(
                url=url,
                status=resp.status,
                reason=resp.reason,
                headers=resp_headers,
                body=_decode_body(raw, resp_headers),
            )
    except urllib.error.HTTPError as e:
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        raw = e.read(max_bytes) if hasattr(e, "read") else b""
        return HttpResponse(
            url=url,
            status=e.code,
            reason=e.reason or "",
            headers=resp_headers,
            body=_decode_body(raw, resp_headers),
        )
    except (urllib.error.URLError, ssl.SSLError, OSError) as e:
        return HttpResponse(url=url, status=0, reason="", headers={}, body="", error=str(e))


def host_of(url: str) -> str:
    return urlparse(url).hostname or ""


def normalize_url(url: str) -> str:
    if not urlparse(url).scheme:
        return "https://" + url
    return url
