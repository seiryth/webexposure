"""Command-line entry point: `webexposure example.com`."""

import argparse
import socket
import ssl
import sys
import warnings
from datetime import UTC, datetime

import httpx

from webexposure import USER_AGENT, __version__
from webexposure.checks.headers import check_headers
from webexposure.checks.tls import CertificateResult
from webexposure.findings import Finding, Status


def normalise_target(target: str) -> str:
    """Turn 'example.com' into 'https://example.com'. Keep an explicit scheme."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    return target


def fetch(url: str) -> httpx.Response:
    """Make a single, normal GET request, the same as a browser visiting the page."""
    return httpx.get(
        url,
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
        timeout=10.0,
    )


def fetch_certificate(host: str, port: int = 443) -> CertificateResult:
    """Connect over TLS and read the site's certificate, the way a browser checks it.

    Network errors (DNS failure, timeout, refused connection) are not caught here.
    They mean the site could not be reached, which the caller already handles.
    """
    # Uses the system's trusted certificate authorities, like a browser does.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=10.0) as sock:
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


# Enough for real sites (http://a -> http://www.a -> https://www.a), and stops redirect loops.
MAX_REDIRECTS = 5


def fetch_http_redirect_target(host: str) -> str | None:
    """Follow redirects from http://host and return where a visitor ends up.

    Stops as soon as a redirect points to https://, so a broken certificate
    is reported by the certificate check and not blamed on the redirect.
    Returns None when the site does not answer on plain HTTP at all.
    """
    url = f"http://{host}"
    try:
        for _ in range(MAX_REDIRECTS):
            response = httpx.get(
                url,
                headers={"User-Agent": USER_AGENT},
                follow_redirects=False,
                timeout=10.0,
            )
            if not response.is_redirect:
                return url  # a real page, served over plain HTTP
            # join() also handles relative redirects such as "Location: /home".
            url = str(response.url.join(response.headers["location"]))
            if url.startswith("https://"):
                return url
    except (httpx.ConnectError, httpx.ConnectTimeout):
        # Port 80 is closed or firewalled: no unencrypted page can be loaded.
        return None
    return url  # too many redirects, and still on http://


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
        context.minimum_version = version
        context.maximum_version = version

    try:
        with socket.create_connection((host, port), timeout=10.0) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return True  # the handshake completed
    except ssl.SSLError as exc:
        if exc.reason == "NO_PROTOCOLS_AVAILABLE":
            return None  # our side could not offer this version at all
        return False  # the server refused the handshake
    except ConnectionResetError:
        return False  # some servers just hang up on old handshakes


def print_report(url: str, findings: list[Finding]) -> None:
    print(f"\nwebexposure {__version__}: public check of {url}\n")
    width = max(len(f.check) for f in findings)
    for f in findings:
        print(f"  [{f.status.value}]  {f.check:<{width}}  {f.message}")

    counts = {s: sum(f.status is s for f in findings) for s in Status}
    print(
        f"\n  {counts[Status.PASS]} passed, {counts[Status.WARN]} warnings, "
        f"{counts[Status.FAIL]} failed\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webexposure",
        description="Check what a website exposes to the internet. "
        "Only scan websites you own or have permission to test.",
    )
    parser.add_argument("target", help="domain or URL to check, e.g. example.com")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    url = normalise_target(args.target)
    try:
        response = fetch(url)
    except httpx.HTTPError as exc:
        print(f"Could not reach {url}: {exc}", file=sys.stderr)
        return 2

    if response.status_code >= 400:
        print(
            f"Warning: {response.url} answered with HTTP {response.status_code}. "
            "The headers below come from an error page and may not match the real site.",
            file=sys.stderr,
        )

    findings = check_headers(response.headers)
    print_report(str(response.url), findings)

    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
