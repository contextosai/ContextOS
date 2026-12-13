"""HTTP transport policy for sync and async clients."""
import ssl
import urllib.parse
import urllib.request
from typing import Optional


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses redirects: urllib would resend the bearer token to wherever one points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def opener(base_url: str, allow_http: bool, tls_context: Optional[ssl.SSLContext]):
    """Use a dedicated HTTPS handler for the caller's private trust and client identity."""
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("base_url must be an http(s) URL")
    if tls_context is not None:
        if parsed.scheme != "https":
            raise ValueError("tls_context requires an https URL")
        if not tls_context.check_hostname or tls_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("tls_context must verify server certificates and hostnames")
        return urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=tls_context))
    if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK and not allow_http:
        raise ValueError("base_url is plain http to a remote host: the token would travel in the clear; "
                         "use https, or pass allow_http=True")
    return _OPENER


def _retry_after(header: Optional[str], attempt: int) -> float:
    fallback = min(0.2 * 2 ** attempt, 5.0)
    if not header:
        return fallback
    try:
        seconds = float(header)
    except ValueError:
        return fallback
    if seconds != seconds or seconds <= 0.0 or seconds == float("inf"):
        return fallback
    return min(seconds, 30.0)
