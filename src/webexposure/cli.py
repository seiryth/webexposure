"""Command-line entry point: `webexposure example.com`."""

import argparse
import errno
import io
import os
import re
import ssl
import sys
from datetime import UTC, datetime

import httpx

from webexposure import USER_AGENT, __version__
from webexposure.browsers import BROWSERS, user_agent_for
from webexposure.checks.cookies import check_cookies
from webexposure.checks.headers import check_headers
from webexposure.checks.tls import (
    check_certificate,
    check_https_redirect,
    check_old_tls_versions,
)
from webexposure.findings import Finding, Status, quote
from webexposure.network import (
    fetch,
    fetch_certificate,
    fetch_http_redirect_target,
    has_valid_port,
    probe_tls_version,
)

# Problems that can happen while talking to a site. ssl.SSLError and socket
# timeouts are both kinds of OSError; httpx has its own error types. The last two
# happen when a site redirects to an address that is not valid.
NETWORK_ERRORS = (OSError, httpx.HTTPError, httpx.InvalidURL, UnicodeError)


def normalise_target(target: str) -> str:
    """Turn 'example.com' into 'https://example.com'. Keep an explicit scheme."""
    target = target.strip()
    # Only look at the start: "://" can also appear later, as in example.com/?u=http://x
    if not re.match(r"[a-z][a-z0-9+.-]*://", target, re.IGNORECASE):
        target = "https://" + target
    return target


def parse_target(target: str) -> httpx.URL:
    """Turn what the user typed into a URL, or raise ValueError saying what is wrong."""
    try:
        url = httpx.URL(normalise_target(target))
        # The network code does these two conversions later. Doing them now catches
        # impossible names, such as "a..b", before anything is sent.
        url.host.encode("idna")
        url.raw_host.decode("ascii").encode("idna")
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError(f"'{target}' is not a valid address: {exc}") from exc

    if url.scheme not in ("http", "https"):
        raise ValueError(f"'{target}' must start with http:// or https://")
    if not url.host:
        raise ValueError(f"'{target}' has no domain name")
    if not has_valid_port(url):
        raise ValueError(f"'{target}' has a port outside 1-65535")
    return url


def check_https(url: httpx.URL, user_agent: str = USER_AGENT) -> list[Finding]:
    """Run the HTTPS checks that make sense for this address.

    Without a port, that is all of them, on the standard ports 443 and 80.
    With a custom port, only that port is checked, because another port
    can belong to a completely different service.
    """
    # raw_host is the name as it is sent over the network, so "münchen.de" is
    # "xn--mnchen-3ya.de". That way every check talks to the same server as fetch().
    host = url.raw_host.decode("ascii")

    # httpx also returns None for http://...:80 and https://...:443
    if url.port is None:
        return [
            check_certificate_of(host, 443),
            check_redirect_of(host, 80, user_agent),
            check_tls_versions_of(host, 443),
        ]
    if url.scheme == "https":
        return [
            check_certificate_of(host, url.port),
            check_tls_versions_of(host, url.port),
        ]
    return [check_redirect_of(host, url.port, user_agent)]


# One check failing to connect doesn't stop the others or the report, so each
# of these three turns a network problem into a warning.


def check_certificate_of(host: str, port: int) -> Finding:
    try:
        return check_certificate(fetch_certificate(host, port), datetime.now(UTC))
    except NETWORK_ERRORS as exc:
        return could_not_check("TLS Certificate", exc)


def check_redirect_of(host: str, port: int, user_agent: str) -> Finding:
    try:
        return check_https_redirect(fetch_http_redirect_target(host, port, user_agent))
    except NETWORK_ERRORS as exc:
        return could_not_check("HTTPS Redirect", exc)


def check_tls_versions_of(host: str, port: int) -> Finding:
    try:
        accepted = {
            "TLS 1.0": probe_tls_version(host, ssl.TLSVersion.TLSv1, port),
            "TLS 1.1": probe_tls_version(host, ssl.TLSVersion.TLSv1_1, port),
        }
        # Only a server that accepts an old version can be stuck on old versions,
        # so most sites don't need these extra handshakes.
        modern_accepted = True
        if any(accepted.values()):
            modern_accepted = any(
                probe_tls_version(host, version, port)
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
            )
        return check_old_tls_versions(accepted, modern_accepted)
    except NETWORK_ERRORS as exc:
        return could_not_check("Old TLS Versions", exc)


def could_not_check(check: str, exc: Exception) -> Finding:
    return Finding(check, Status.WARN, f"Could not check: {short(exc)}")


def short(text: object) -> str:
    """Shorten an address or error message, which can contain text from the site."""
    return quote(str(text), 200)


def without_login(url: httpx.URL) -> httpx.URL:
    """Remove "user:password@", so a saved report doesn't contain a password."""
    return url.copy_with(userinfo=b"")


def safe_text(text: str) -> str:
    """Make text from a website safe to print in a terminal.

    A header can contain invisible control codes that clear the screen, change
    colours or reverse text. They are shown as plain text instead, e.g. "\\x1b".
    """
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def print_report(url: str, findings: list[Finding], browser: str | None = None) -> None:
    seen_by = f" as {browser.capitalize()}" if browser else ""
    width = max(len(f.check) for f in findings)
    counts = {s: sum(f.status is s for f in findings) for s in Status}
    lines = [
        f"\nwebexposure {__version__}: public check of {safe_text(url)}{seen_by}\n",
        *(
            f"  [{f.status.value}]  {f.check:<{width}}  {safe_text(f.message)}"
            for f in findings
        ),
        f"\n  {counts[Status.PASS]} passed, {counts[Status.WARN]} warnings, "
        f"{counts[Status.FAIL]} failed\n",
    ]
    try:
        print("\n".join(lines), flush=True)
    except OSError as exc:
        # A program such as `head` stops reading when it has enough lines. That is
        # fine. Windows reports it as EINVAL.
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        # Python tries to print the rest when it exits, so send that nowhere.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130  # what the shell itself uses for a program stopped with Ctrl+C


def run(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(
        prog="webexposure",
        description="Check what a website exposes to the internet. "
        "Only scan websites you own or have permission to test.",
    )
    parser.add_argument("target", help="domain or URL to check, e.g. example.com")
    parser.add_argument(
        "--browser",
        choices=sorted(BROWSERS),
        help="ask for the page this browser gets, because some sites answer tools "
        "differently; webexposure still identifies itself",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    # Output saved to a file on Windows often uses an encoding that lacks many
    # characters. Print those as "\\u2713" instead of crashing on them.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        target = parse_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))  # prints the message and exits with code 2

    url = str(without_login(target))
    user_agent = user_agent_for(args.browser)
    try:
        response = fetch(str(target), user_agent)
    except NETWORK_ERRORS as exc:
        # A broken certificate or outdated TLS also makes the page request fail.
        # Run the HTTPS checks anyway, so the report can say what is wrong.
        https_findings = check_https(target, user_agent)
        if any(f.status is Status.FAIL for f in https_findings):
            print(safe_text(f"Could not load {url}: {short(exc)}"), file=sys.stderr)
            print_report(url, https_findings, args.browser)
            return 1
        print(safe_text(f"Could not reach {url}: {short(exc)}"), file=sys.stderr)
        return 2

    final_url = short(without_login(response.url))
    if response.status_code >= 400:
        print(
            safe_text(
                f"Warning: {final_url} answered with HTTP {response.status_code}. "
                "The headers below come from an error page and may not match the real site."
            ),
            file=sys.stderr,
        )

    findings = check_headers(response.headers, https=response.url.scheme == "https")
    # Sites often set cookies while redirecting, for example from / to /en/.
    set_cookie_headers = [
        header
        for r in (*response.history, response)
        for header in r.headers.get_list("set-cookie")
    ]
    findings += check_cookies(set_cookie_headers, datetime.now(UTC))
    findings += check_https(response.url, user_agent)
    print_report(final_url, findings, args.browser)

    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
