"""Network code: everything that talks to the website being checked.

The checks in webexposure.checks never touch the network. They judge the
facts that the functions here collect.
"""

import errno
import html
import ipaddress
import re
import socket
import ssl
import time
import warnings
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from functools import wraps
from threading import Thread
from typing import ParamSpec, TypeVar

import dns.flags
import dns.name
import dns.resolver
import httpx
from dns.rdatatype import RdataType
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.RRSIG import RRSIG

from webexposure import USER_AGENT
from webexposure.checks.dnssec import DnssecRecords
from webexposure.checks.files import FileAnswer
from webexposure.checks.mail import (
    MAX_SPF_LOOKUPS,
    MailRecords,
    dmarc_tags,
    is_dmarc,
    is_spf,
    spf_targets,
)
from webexposure.checks.pages import PageAnswer
from webexposure.checks.tls import CertificateResult

TIMEOUT = 10.0  # seconds to wait for each connection or answer
MAX_SECONDS = 30.0  # for everything one of the functions below does

# Enough for real sites (http://a -> http://www.a -> https://www.a), and stops redirect loops.
MAX_REDIRECTS = 10

# The deep check asks many things, so it waits between them to spare the site.
PAUSE = 0.2  # seconds
MAX_FAILURES = 3  # in a row, before it stops asking

# Enough to reach the title of the pages that the deep check looks for.
MAX_PAGE_START = 16_384  # bytes

# A firewall often gives no answer at all, so waiting for TIMEOUT would take minutes.
PORT_TIMEOUT = 2.0  # seconds

# This computer has no connection for this kind of address, usually IPv6.
NO_ROUTE = (errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)

# ssl.OP_LEGACY_SERVER_CONNECT only has a name from Python 3.12. This is its value.
OP_LEGACY_SERVER_CONNECT = 0x4

# What dnspython raises for a name that can't exist.
INVALID_NAMES = (
    dns.name.BadEscape,
    dns.name.EmptyLabel,
    dns.name.IDNAException,
    dns.name.LabelTooLong,
    dns.name.NameTooLong,
)

P = ParamSpec("P")
T = TypeVar("T")
Answer = TypeVar("Answer", FileAnswer, PageAnswer)


def limit_time(function: Callable[P, T]) -> Callable[P, T]:
    """Make a network function raise TimeoutError after MAX_SECONDS.

    TIMEOUT starts again with every byte that arrives, so a site that sends one byte
    at a time could stall the scan for hours. Python can't interrupt a function from
    the outside, so it runs in a thread that we stop waiting for.
    """

    @wraps(function)
    def limited(*args: P.args, **kwargs: P.kwargs) -> T:
        results: list[T] = []
        errors: list[BaseException] = []

        def run() -> None:
            try:
                results.append(function(*args, **kwargs))
            except BaseException as exc:
                errors.append(exc)

        # Python doesn't wait for a daemon thread when the program ends.
        thread = Thread(target=run, daemon=True)
        thread.start()
        deadline = time.monotonic() + MAX_SECONDS
        while thread.is_alive() and time.monotonic() < deadline:
            thread.join(0.1)  # short, because Windows ignores Ctrl+C while waiting
        if errors:
            raise errors[0]
        if results:
            return results[0]
        raise TimeoutError(f"no complete answer within {MAX_SECONDS:.0f} seconds")

    return limited


def has_valid_port(url: httpx.URL) -> bool:
    """Say whether the port exists. Without this check, 99999 can become 34463."""
    return url.port is None or 1 <= url.port <= 65535


def _client(user_agent: str) -> httpx.Client:
    try:
        return httpx.Client(headers={"User-Agent": user_agent}, timeout=TIMEOUT)
    except (ValueError, ImportError, httpx.InvalidURL) as exc:
        # httpx reads the proxy from the system settings and supports only some kinds.
        raise httpx.ProxyError(f"cannot use this computer's proxy: {exc}") from exc


def _visit(url: str, user_agent: str) -> Iterator[httpx.Response]:
    """Request a page and yield each response on the way, one per redirect.

    Only the headers are read. The connection is closed before the page itself
    is downloaded, so a huge or slow page can't fill the memory or stall the scan.
    """
    with _client(user_agent) as client:
        request = client.build_request("GET", url)
        for _ in range(MAX_REDIRECTS + 1):
            if not has_valid_port(request.url):
                raise httpx.InvalidURL(f"port {request.url.port} does not exist")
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


@limit_time
def fetch(url: str, user_agent: str = USER_AGENT) -> httpx.Response:
    """Visit a page like a browser, following redirects, and return the last response.

    Use its headers, status code and URL. The page content is not downloaded.
    Its history holds the earlier responses, one per redirect.
    """
    *earlier, last = _visit(url, user_agent)
    last.history = earlier
    return last


def fetch_file_answers(
    site: httpx.URL, paths: list[str], user_agent: str = USER_AGENT
) -> dict[str, FileAnswer]:
    """Ask what the server says about each path, without downloading any file."""
    return _ask_all(site, paths, user_agent, _ask_about_file)


def fetch_page_answers(
    site: httpx.URL, paths: list[str], user_agent: str = USER_AGENT
) -> dict[str, PageAnswer]:
    """Get the status and the title of each page."""
    return _ask_all(site, paths, user_agent, _ask_for_title)


def _ask_all(
    site: httpx.URL,
    paths: list[str],
    user_agent: str,
    ask: Callable[[httpx.Client, httpx.URL], Answer],
) -> dict[str, Answer]:
    """Ask about each path, slowly, and stop when the site doesn't want more.

    Redirects are not followed, so every request goes to this site. A path without
    an answer is left out of the result.
    """
    answers: dict[str, Answer] = {}
    failures = 0
    with _client(user_agent) as client:
        for number, path in enumerate(paths):
            if number:
                time.sleep(PAUSE)
            url = site.copy_with(raw_path=path.encode("ascii"), fragment=None)
            try:
                answers[path] = ask(client, url)
            except (OSError, httpx.HTTPError):
                # A firewall can hang up on a name such as .env, so try the others.
                failures += 1
                if failures == MAX_FAILURES:
                    break
                continue
            failures = 0
            if answers[path].status == 429:
                break  # "Too Many Requests"
    return answers


@limit_time
def _ask_about_file(client: httpx.Client, url: httpx.URL) -> FileAnswer:
    # The answer to HEAD has no contents, so a secret never leaves the server.
    response = client.head(url)
    if response.status_code in (405, 501):  # this server doesn't support HEAD
        with client.stream("GET", url) as response:
            pass  # hang up without reading the contents
    size = response.headers.get("Content-Length", "")
    return FileAnswer(
        response.status_code,
        response.headers.get("Content-Type", ""),
        # int() alone also accepts "-1", and refuses more than 4300 digits.
        int(size) if size.isascii() and size.isdigit() and len(size) < 20 else None,
    )


@limit_time
def _ask_for_title(client: httpx.Client, url: httpx.URL) -> PageAnswer:
    # Without compression, so that a small answer can't become a huge page.
    headers = {"Accept-Encoding": "identity"}
    start = b""
    with client.stream("GET", url, headers=headers) as response:
        if response.status_code == 200:
            for chunk in response.iter_raw():
                start += chunk
                # Hang up after the title, because the rest can hold secrets.
                if b"</title" in start.lower() or len(start) >= MAX_PAGE_START:
                    break
    text = start[:MAX_PAGE_START].decode(errors="replace")
    title = re.search(r"<title[^<>]*>([^<]*)", text, re.IGNORECASE)
    return PageAnswer(
        response.status_code,
        " ".join(html.unescape(title[1]).split()) if title else "",
    )


@limit_time
def find_public_addresses(host: str) -> list[str]:
    """Return the first IPv4 and the first IPv6 address of a host.

    Addresses on a private network are left out: they lead to another computer for
    everybody who looks them up, so they say nothing about this host.
    """
    first: dict[int, str] = {}
    for family, _, _, _, sockaddr in socket.getaddrinfo(
        host, None, type=socket.SOCK_STREAM
    ):
        address = str(sockaddr[0])
        ip = ipaddress.ip_address(address)
        if ip.is_global and not ip.is_multicast:
            first.setdefault(family, address)
    return list(first.values())


def find_open_ports(address: str, ports: list[int]) -> set[int] | None:
    """Return which ports accept a connection, or None without a route to the address.

    Every connection is closed at once and nothing is sent.
    """
    found = set()
    for number, port in enumerate(ports):
        if number:
            time.sleep(PAUSE)
        try:
            with socket.create_connection((address, port), timeout=PORT_TIMEOUT):
                found.add(port)
        except OSError as exc:
            if exc.errno in NO_ROUTE:
                return None
    return found


@limit_time
def fetch_certificate(host: str, port: int = 443) -> CertificateResult:
    """Connect over TLS and read the site's certificate, the way a browser checks it.

    Network errors (DNS failure, timeout, refused connection) are not caught here.
    They mean the site could not be reached, which the caller already handles.
    """
    # Uses the system's trusted certificate authorities, like a browser does.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        # server_hostname tells the server which site we want, and makes
        # Python check that the certificate was issued for that name.
        with (
            socket.create_connection((host, port), timeout=TIMEOUT) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls,
        ):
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


@limit_time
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
    answered = False
    try:
        for response in _visit(str(url), user_agent):
            answered = True
            if response.next_request is None:
                break  # a real page, served over plain HTTP
            url = response.next_request.url
            if url.scheme == "https":
                break
    except (httpx.ConnectError, httpx.ConnectTimeout):
        if answered:
            raise  # this site does answer, but it redirects to one that doesn't
        # The port is closed or firewalled: no unencrypted page can be loaded.
        return None
    except httpx.TooManyRedirects:
        pass  # still on http:// after all those redirects
    return str(url)


@limit_time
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
        with (
            socket.create_connection((host, port), timeout=TIMEOUT) as sock,
            context.wrap_socket(sock, server_hostname=host),
        ):
            return True  # the handshake completed
    except ssl.SSLError as exc:
        if exc.reason == "NO_PROTOCOLS_AVAILABLE":
            return None  # our side could not offer this version at all
        return False  # the server refused the handshake
    except ConnectionResetError:
        return False  # some servers just hang up on old handshakes


def _dnssec_resolver() -> dns.resolver.Resolver:
    """Return a resolver that also gets records that DNSSEC marks as broken."""
    resolver = dns.resolver.Resolver()
    # DO asks for the signatures too. CD asks for the records even when they are
    # broken. Without it, a DNS server that checks them only says that it failed.
    resolver.use_edns(0, dns.flags.DO, 1232)
    resolver.flags = dns.flags.RD | dns.flags.CD
    return resolver


@limit_time
def find_domain(host: str) -> str | None:
    """Return the domain that a website belongs to, or None if there is none.

    For www.example.com that is example.com. DNS knows where a domain starts, so
    this also works for example.co.uk without a list of all such endings.
    """
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass  # a name, as expected

    host = host.rstrip(".").lower()
    if host.count(".") > 1:  # "www.com" is a domain of its own
        host = host.removeprefix("www.")
    if "." not in host:
        return None  # a name on the local network, such as "localhost"
    zone = dns.resolver.zone_for_name(
        host, resolver=_dnssec_resolver(), lifetime=TIMEOUT
    )
    if zone == dns.name.root:
        return None  # the internet doesn't know this ending, for example "nas.local"
    domain = zone.to_text(omit_final_dot=True)
    if "." not in domain:
        # Some countries, such as Germany, can keep small domains in their own zone.
        domain = ".".join(host.split(".")[-2:])
    return domain


def _text_records(name: str) -> list[str]:
    """Look up the TXT records of a name. Long ones are stored in several pieces."""
    try:
        # The dot at the end stops DNS from trying the name on the local network too.
        answer = dns.resolver.resolve(f"{name.rstrip('.')}.", "TXT", lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except INVALID_NAMES:
        return []  # a typing mistake in a record, such as "include:example..com"
    return [b"".join(record.strings).decode("latin-1") for record in answer]


@limit_time
def fetch_text_records(names: list[str]) -> dict[str, list[str]]:
    """Look up the TXT records of several names."""
    return {name: _text_records(name) for name in names}


@limit_time
def fetch_spf(domain: str) -> dict[str, list[str]]:
    """Look up the SPF records of a domain and of every domain they point to.

    The result has the records for each domain. We stop when there are more domains
    than a receiver looks up, because the record is then wrong in any case.
    """
    found: dict[str, list[str]] = {}
    waiting = [domain]
    while waiting and len(found) <= MAX_SPF_LOOKUPS + 1:
        current = waiting.pop(0)
        if current in found:
            continue
        found[current] = [text for text in _text_records(current) if is_spf(text)]
        if len(found[current]) == 1:
            waiting += spf_targets(found[current][0])
    return found


@limit_time
def fetch_dmarc(domain: str) -> MailRecords:
    """Look up the DMARC record that applies to a domain.

    When the domain has none, a parent domain can have one. This is the "DNS tree
    walk" of RFC 9989, which also sets the limit of 7 labels for parents.
    """
    records = [text for text in _text_records(f"_dmarc.{domain}") if is_dmarc(text)]
    if records:
        return MailRecords(domain, records)

    found = MailRecords(domain, [])
    parent = domain.split(".")[1:][-7:]
    while parent:
        name = ".".join(parent)
        records = [text for text in _text_records(f"_dmarc.{name}") if is_dmarc(text)]
        if len(records) == 1:
            kind = dmarc_tags(records[0]).get("psd")
            # "psd=y" marks an ending such as "gov.uk". A domain below it comes first.
            if kind != "y" or not found.records:
                found = MailRecords(name, records)
            if kind in ("y", "n"):
                break
        parent = parent[1:]
    return found


@limit_time
def fetch_dnssec(domain: str) -> DnssecRecords:
    """Look up the records that protect the DNS answers for a domain."""
    resolver = _dnssec_resolver()
    zone = dns.resolver.zone_for_name(f"{domain}.", resolver=resolver, lifetime=TIMEOUT)

    ds: list[DS] = []
    keys: list[DNSKEY] = []
    signatures: list[RRSIG] = []
    for kind in (RdataType.DS, RdataType.DNSKEY, RdataType.SOA):
        try:
            answer = resolver.resolve(zone, kind, lifetime=TIMEOUT)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        for rrset in answer.response.answer:
            for record in rrset:
                if isinstance(record, DS):
                    ds.append(record)
                elif isinstance(record, DNSKEY):
                    keys.append(record)
                elif isinstance(record, RRSIG) and kind != RdataType.DS:
                    signatures.append(record)  # those of the DS are by the parent
    return DnssecRecords(zone.to_text(), ds, keys, signatures)
