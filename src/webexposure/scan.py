"""Run the checks and collect their findings.

This connects the two halves of webexposure: network.py collects facts about a
site, and webexposure.checks judges them.
"""

import secrets
import ssl
from datetime import UTC, datetime

import dns.exception
import dns.resolver
import httpx

from webexposure import USER_AGENT
from webexposure.checks import ports
from webexposure.checks.cookies import check_cookies
from webexposure.checks.dnssec import check_dnssec
from webexposure.checks.files import (
    CHECK,
    FILES,
    check_files,
    looks_like_file,
    made_up_name,
)
from webexposure.checks.headers import check_headers
from webexposure.checks.mail import check_dmarc, check_spf
from webexposure.checks.pages import (
    ADMIN_PAGES,
    FOLDERS,
    LISTINGS,
    PAGES,
    check_pages,
)
from webexposure.checks.tls import (
    check_certificate,
    check_https_redirect,
    check_old_tls_versions,
)
from webexposure.findings import Finding, Status, short
from webexposure.network import (
    fetch_certificate,
    fetch_dmarc,
    fetch_dnssec,
    fetch_file_answers,
    fetch_http_redirect_target,
    fetch_page_answers,
    fetch_spf,
    find_domain,
    find_open_ports,
    find_public_addresses,
    probe_tls_version,
)

# Problems that can happen while talking to a site. ssl.SSLError and socket
# timeouts are both kinds of OSError; httpx and dnspython have their own error types.
# The last two happen when a site redirects to an address that is not valid.
NETWORK_ERRORS = (
    OSError,
    httpx.HTTPError,
    dns.exception.DNSException,
    httpx.InvalidURL,
    UnicodeError,
)


def check_page(response: httpx.Response, user_agent: str = USER_AGENT) -> list[Finding]:
    """Run every check for a page that fetch() has loaded."""
    findings = check_headers(response.headers, https=response.url.scheme == "https")
    # Sites often set cookies while redirecting, for example from / to /en/.
    set_cookie_headers = [
        header
        for r in (*response.history, response)
        for header in r.headers.get_list("set-cookie")
    ]
    findings += check_cookies(set_cookie_headers, datetime.now(UTC))
    findings += check_https(response.url, user_agent)
    # A redirect can end on another domain, but the user asked about the first one.
    first = response.history[0] if response.history else response
    findings += check_domain(first.url.raw_host.decode("ascii"))
    return findings


def find_cause(url: httpx.URL, user_agent: str = USER_AGENT) -> list[Finding]:
    """Look for the reason why a page can't be loaded. Empty when we don't know it."""
    # A broken certificate or outdated TLS stops the page request.
    findings = check_https(url, user_agent)
    if any(f.status is Status.FAIL for f in findings):
        return findings

    # With broken DNSSEC, many DNS servers don't give the address of the site. The
    # HTTPS checks can't connect then, so their findings mean nothing.
    try:
        domain = find_domain(url.raw_host.decode("ascii"))
    except NETWORK_ERRORS:
        return []
    if domain is None:
        return []
    finding = check_dnssec_of(domain)
    return [finding] if finding.status is Status.FAIL else []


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


def check_domain(host: str) -> list[Finding]:
    """Run the email and DNSSEC checks for the domain that a website belongs to."""
    try:
        domain = find_domain(host)
    except NETWORK_ERRORS as exc:
        return [could_not_check(name, exc) for name in ("SPF", "DMARC", "DNSSEC")]
    if domain is None:
        return []  # an IP address or a name on the local network
    return [check_spf_of(domain), check_dmarc_of(domain), check_dnssec_of(domain)]


def check_spf_of(domain: str) -> Finding:
    try:
        return check_spf(domain, fetch_spf(domain))
    except NETWORK_ERRORS as exc:
        return could_not_check("SPF", exc)


def check_dmarc_of(domain: str) -> Finding:
    try:
        return check_dmarc(domain, fetch_dmarc(domain))
    except NETWORK_ERRORS as exc:
        return could_not_check("DMARC", exc)


def check_dnssec_of(domain: str) -> Finding:
    try:
        return check_dnssec(domain, fetch_dnssec(domain), datetime.now(UTC))
    except NETWORK_ERRORS as exc:
        return could_not_check("DNSSEC", exc)


def check_files_of(site: httpx.URL, user_agent: str = USER_AGENT) -> list[Finding]:
    """Look for exposed files. Only call this for a site that belongs to the user."""
    word = secrets.token_hex(8)
    try:
        answers = fetch_file_answers(site, list(FILES), user_agent)
        made_up = {
            path: made_up_name(path, word)
            for path in FILES
            if looks_like_file(answers.get(path))
        }
        # Many paths share a made-up name, so ask for each name only once.
        names = list(dict.fromkeys(made_up.values()))
        made_up_answers = fetch_file_answers(site, names, user_agent) if names else {}
    except NETWORK_ERRORS as exc:
        return [could_not_check(CHECK, exc)]
    return check_files(
        answers,
        {
            path: made_up_answers[name]
            for path, name in made_up.items()
            if name in made_up_answers
        },
    )


def check_pages_of(site: httpx.URL, user_agent: str = USER_AGENT) -> list[Finding]:
    """Look for folder listings and admin pages. Only call this for the user's site."""
    try:
        answers = fetch_page_answers(site, [*FOLDERS, *PAGES], user_agent)
    except NETWORK_ERRORS as exc:
        return [could_not_check(name, exc) for name in (LISTINGS, ADMIN_PAGES)]
    return check_pages(answers)


def check_ports_of(host: str) -> list[Finding]:
    """Look for open ports. Only call this for a host that belongs to the user."""
    try:
        addresses = find_public_addresses(host)
    except NETWORK_ERRORS as exc:
        return [could_not_check(ports.CHECK, exc)]
    # Port numbers from 49152 are never given to a service.
    unlikely_port = 49152 + secrets.randbelow(16384)
    open_ports = {}
    for address in addresses:
        found = find_open_ports(address, list(ports.PORTS))
        if found:
            found |= find_open_ports(address, [unlikely_port]) or set()
        if found is not None:
            open_ports[address] = found
    if not open_ports:
        message = (
            f"Could not check: {host} has no public address that this computer can "
            "connect to."
        )
        return [Finding(ports.CHECK, Status.WARN, message)]
    return ports.check_ports(open_ports, unlikely_port)


def could_not_check(check: str, exc: Exception) -> Finding:
    return Finding(check, Status.WARN, f"Could not check: {short_reason(exc)}")


def short_reason(exc: Exception) -> str:
    """Say in a few words why something on the network failed."""
    if isinstance(exc, dns.exception.Timeout):
        # The original message lists every attempt, which hides what went wrong.
        return "no answer from DNS."
    if isinstance(exc, dns.resolver.NoNameservers):
        return "the DNS server failed."
    return short(exc)
