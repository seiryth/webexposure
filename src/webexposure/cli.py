"""Command-line entry point: `webexposure example.com`."""

import argparse
import ssl
import sys
from datetime import UTC, datetime

import httpx

from webexposure import __version__
from webexposure.checks.headers import check_headers
from webexposure.checks.tls import (
    check_certificate,
    check_https_redirect,
    check_old_tls_versions,
)
from webexposure.findings import Finding, Status
from webexposure.network import (
    fetch,
    fetch_certificate,
    fetch_http_redirect_target,
    probe_tls_version,
)

# Network problems the HTTPS checks can run into. ssl.SSLError and socket
# timeouts are both kinds of OSError; httpx has its own error types.
NETWORK_ERRORS = (OSError, httpx.HTTPError)


def normalise_target(target: str) -> str:
    """Turn 'example.com' into 'https://example.com'. Keep an explicit scheme."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    return target


def check_https(host: str) -> list[Finding]:
    """Run the HTTPS and certificate checks against a host.

    One check failing to connect doesn't stop the others or the report.
    """
    findings = []

    try:
        certificate = fetch_certificate(host)
        findings.append(check_certificate(certificate, datetime.now(UTC)))
    except NETWORK_ERRORS as exc:
        findings.append(
            Finding("TLS Certificate", Status.WARN, f"Could not check: {exc}")
        )

    try:
        findings.append(check_https_redirect(fetch_http_redirect_target(host)))
    except NETWORK_ERRORS as exc:
        findings.append(
            Finding("HTTPS Redirect", Status.WARN, f"Could not check: {exc}")
        )

    try:
        accepted = {
            "TLS 1.0": probe_tls_version(host, ssl.TLSVersion.TLSv1),
            "TLS 1.1": probe_tls_version(host, ssl.TLSVersion.TLSv1_1),
        }
        findings.append(check_old_tls_versions(accepted))
    except NETWORK_ERRORS as exc:
        findings.append(
            Finding("Old TLS Versions", Status.WARN, f"Could not check: {exc}")
        )

    return findings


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
        # A broken certificate also makes the page request fail. Run the HTTPS
        # checks anyway, so the report can say what is wrong with it.
        https_findings = check_https(httpx.URL(url).host)
        if any(f.status is Status.FAIL for f in https_findings):
            print(f"Could not load {url}: {exc}", file=sys.stderr)
            print_report(url, https_findings)
            return 1
        print(f"Could not reach {url}: {exc}", file=sys.stderr)
        return 2

    if response.status_code >= 400:
        print(
            f"Warning: {response.url} answered with HTTP {response.status_code}. "
            "The headers below come from an error page and may not match the real site.",
            file=sys.stderr,
        )

    findings = check_headers(response.headers)
    findings += check_https(response.url.host)
    print_report(str(response.url), findings)

    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
