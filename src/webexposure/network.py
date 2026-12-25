"""Network code: everything that talks to the website being checked.

The checks in webexposure.checks never touch the network. They judge the
facts that the functions here collect.
"""

import socket
import ssl
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime

import httpx

from webexposure import USER_AGENT
from webexposure.checks.tls import CertificateResult

TIMEOUT = 10.0  # seconds to wait for each connection or answer

# Enough for real sites (http://a -> http://www.a -> https://www.a), and stops redirect loops.
MAX_REDIRECTS = 10

# ssl.OP_LEGACY_SERVER_CONNECT only has a name from Python 3.12. This is its value.
OP_LEGACY_SERVER_CONNECT = 0x4


def _visit(url: str, user_agent: str) -> Iterator[httpx.Response]:
    """Request a page and yield each response on the way, one per redirect.

    Only the headers are read. The connection is closed before the page itself
    is downloaded, so a huge or slow page can't fill the memory or stall the scan.
    """
    with httpx.Client(headers={"User-Agent": user_agent}, timeout=TIMEOUT) as client:
        request = client.build_request("GET", url)
        for _ in range(MAX_REDIRECTS + 1):
            response = client.send(request, stream=True)
            response.close()
            yield response
            # httpx only sets next_request for a redirect with a Location header.
            if response.next_request is None:
                return
            request = response.next_request
    raise httpx.TooManyRedirects(
        f"more than {MAX_REDIRECTS} redirects", request=request
    )


def fetch(url: str, user_agent: str = USER_AGENT) -> httpx.Response:
    """Visit a page like a browser, following redirects, and return the last response.

    Use its headers, status code and URL. The page content is not downloaded.
    Its history holds the earlier responses, one per redirect.
    """
    *earlier, last = _visit(url, user_agent)
    last.history = earlier
    return last


def fetch_certificate(host: str, port: int = 443) -> CertificateResult:
    """Connect over TLS and read the site's certificate, the way a browser checks it.

    Network errors (DNS failure, timeout, refused connection) are not caught here.
    They mean the site could not be reached, which the caller already handles.
    """
    # Uses the system's trusted certificate authorities, like a browser does.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            # server_hostname tells the server which site we want, and makes
            # Python check that the certificate was issued for that name.
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return CertificateResult(error=exc.verify_message)

    # getpeercert() is typed as "maybe None, maybe other value types",
    # so check that we really got the expiry date as text.
    not_after = cert.get("notAfter") if cert else None
    if not isinstance(not_after, str):
        return CertificateResult(error="certificate has no valid expiry date")
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)
    return CertificateResult(not_after=expires)


def fetch_http_redirect_target(
    host: str, port: int = 80, user_agent: str = USER_AGENT
) -> str | None:
    """Follow redirects from http://host and return where a visitor ends up.

    Stops as soon as a redirect points to https://, so a broken certificate
    is reported by the certificate check and not blamed on the redirect.
    Returns None when the site does not answer on plain HTTP at all.
    """
    # Building the URL from its parts adds the [brackets] an IPv6 address needs.
    url = httpx.URL(scheme="http", host=host, port=port)
    try:
        for response in _visit(str(url), user_agent):
            if response.next_request is None:
                break  # a real page, served over plain HTTP
            url = response.next_request.url
            if url.scheme == "https":
                break
    except (httpx.ConnectError, httpx.ConnectTimeout):
        # The port is closed or firewalled: no unencrypted page can be loaded.
        return None
    except httpx.TooManyRedirects:
        pass  # still on http:// after all those redirects
    return str(url)


def probe_tls_version(
    host: str, version: ssl.TLSVersion, port: int = 443
) -> bool | None:
    """Try a TLS handshake that allows only one version.

    Returns True if the server accepted it, False if it refused, and None if
    the TLS library on this machine cannot even make the attempt.
    Network errors (DNS failure, timeout, refused connection) are not caught here.
    """
    # Python warns when TLS 1.0 or 1.1 is used. Here it is the whole point,
    # so silence that warning for these lines only.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Only the protocol version matters here. Certificate trust is checked
        # by fetch_certificate, so a bad certificate must not look like a refusal.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # OpenSSL 3 blocks old protocols by default. Security level 0 allows them.
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        # It also hangs up on very old servers that lack secure renegotiation.
        # Those are the ones most likely to still use TLS 1.0, so let them answer.
        context.options |= OP_LEGACY_SERVER_CONNECT
        context.minimum_version = version
        context.maximum_version = version

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return True  # the handshake completed
    except ssl.SSLError as exc:
        if exc.reason == "NO_PROTOCOLS_AVAILABLE":
            return None  # our side could not offer this version at all
        return False  # the server refused the handshake
    except ConnectionResetError:
        return False  # some servers just hang up on old handshakes
