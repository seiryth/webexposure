import errno
import socket
import ssl
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from functools import partial
from threading import Event

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx
import pytest

from webexposure import USER_AGENT, network
from webexposure.checks.files import FileAnswer
from webexposure.checks.mail import check_spf
from webexposure.checks.pages import PageAnswer
from webexposure.findings import Status

Handler = Callable[[httpx.Request], httpx.Response]


def fake_site(monkeypatch: pytest.MonkeyPatch, handler: Handler) -> None:
    """Let httpx get its answers from a function instead of the internet."""
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(httpx, "Client", partial(httpx.Client, transport=transport))


def fake_pages(
    monkeypatch: pytest.MonkeyPatch, pages: dict[str, httpx.Response]
) -> None:
    """Answer from a fixed table of URL -> response."""
    fake_site(monkeypatch, lambda request: pages[str(request.url)])


def redirect(location: str) -> httpx.Response:
    return httpx.Response(301, headers={"Location": location})


def test_fetch_follows_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    pages = {
        "https://example.com": redirect("https://www.example.com/"),
        "https://www.example.com/": httpx.Response(200, headers={"Server": "nginx"}),
    }
    fake_pages(monkeypatch, pages)

    response = network.fetch("https://example.com")

    assert str(response.url) == "https://www.example.com/"
    assert response.headers["server"] == "nginx"
    assert [str(r.url) for r in response.history] == ["https://example.com"]


def test_requests_identify_themselves(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["User-Agent"])
        return httpx.Response(200)

    fake_site(monkeypatch, answer)

    network.fetch("https://example.com")
    network.fetch_http_redirect_target("example.com")
    network.fetch("https://example.com", "other/1.0")
    network.fetch_http_redirect_target("example.com", 80, "other/1.0")

    assert seen == [USER_AGENT, USER_AGENT, "other/1.0", "other/1.0"]


def test_fetch_does_not_download_the_page(monkeypatch: pytest.MonkeyPatch) -> None:
    def page() -> Iterator[bytes]:
        pytest.fail("the page content was downloaded")
        yield b""

    # The page behind a redirect must be left alone too.
    pages = {
        "https://example.com": httpx.Response(
            301, headers={"Location": "/home"}, content=page()
        ),
        "https://example.com/home": httpx.Response(200, content=page()),
    }
    fake_pages(monkeypatch, pages)

    assert network.fetch("https://example.com").status_code == 200


def test_fetch_gives_up_on_a_redirect_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_site(monkeypatch, lambda request: redirect("https://example.com"))

    with pytest.raises(httpx.TooManyRedirects):
        network.fetch("https://example.com")


@pytest.mark.parametrize("port", [0, 99999])
def test_port_that_does_not_exist_is_never_contacted(
    monkeypatch: pytest.MonkeyPatch, port: int
) -> None:
    # The second address is not in the table, so visiting it would fail the test.
    pages = {"https://example.com": redirect(f"https://example.com:{port}/")}
    fake_pages(monkeypatch, pages)

    with pytest.raises(httpx.InvalidURL, match=f"port {port} does not exist"):
        network.fetch("https://example.com")


@pytest.mark.parametrize("proxy", ["socks5://localhost:1", "foo://localhost:1"])
def test_unusable_proxy_is_a_network_error(
    monkeypatch: pytest.MonkeyPatch, proxy: str
) -> None:
    monkeypatch.setenv("ALL_PROXY", proxy)

    with pytest.raises(httpx.ProxyError, match="cannot use this computer's proxy"):
        network.fetch("https://example.com")


def test_site_that_never_finishes_its_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    finish = Event()

    def stall(request: httpx.Request) -> httpx.Response:
        finish.wait(10)
        return httpx.Response(200)

    fake_site(monkeypatch, stall)
    monkeypatch.setattr(network, "MAX_SECONDS", 0.1)

    with pytest.raises(TimeoutError, match="no complete answer"):
        network.fetch("https://example.com")
    finish.set()


def test_redirect_chain_ending_on_https(monkeypatch: pytest.MonkeyPatch) -> None:
    # The https:// page is not in the table, so visiting it would fail the test.
    pages = {
        "http://example.com": redirect("http://www.example.com/"),
        "http://www.example.com/": redirect("https://www.example.com/"),
    }
    fake_pages(monkeypatch, pages)

    assert (
        network.fetch_http_redirect_target("example.com") == "https://www.example.com/"
    )


def test_relative_redirect_is_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    pages = {
        "http://example.com": redirect("/home"),
        "http://example.com/home": httpx.Response(200),
    }
    fake_pages(monkeypatch, pages)

    assert (
        network.fetch_http_redirect_target("example.com") == "http://example.com/home"
    )


def test_redirect_loop_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_pages(monkeypatch, {"http://example.com": redirect("http://example.com")})

    assert network.fetch_http_redirect_target("example.com") == "http://example.com"


def test_redirect_without_location_is_a_normal_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_pages(monkeypatch, {"http://example.com": httpx.Response(301)})

    assert network.fetch_http_redirect_target("example.com") == "http://example.com"


def test_redirect_check_supports_ipv6_and_custom_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_pages(monkeypatch, {"http://[::1]:8080": redirect("https://[::1]/")})

    assert network.fetch_http_redirect_target("::1", 8080) == "https://[::1]/"


def test_closed_http_port_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    fake_site(monkeypatch, refuse)

    assert network.fetch_http_redirect_target("example.com") is None


def test_redirect_to_a_closed_http_port_is_not_a_closed_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "example.com":
            return redirect("http://old.example.com/")
        raise httpx.ConnectError("connection refused")

    fake_site(monkeypatch, answer)

    with pytest.raises(httpx.ConnectError):
        network.fetch_http_redirect_target("example.com")


def fake_handshake(
    monkeypatch: pytest.MonkeyPatch, error: Exception | None = None
) -> list[ssl.SSLContext]:
    """Replace the TLS handshake. Returns the settings that were used for it."""
    used = []

    def wrap_socket(
        context: ssl.SSLContext, sock: object, server_hostname: str
    ) -> nullcontext[None]:
        used.append(context)
        if error:
            raise error
        return nullcontext()

    monkeypatch.setattr(
        socket, "create_connection", lambda address, timeout: nullcontext()
    )
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap_socket)
    return used


def test_accepted_tls_version(monkeypatch: pytest.MonkeyPatch) -> None:
    used = fake_handshake(monkeypatch)

    assert network.probe_tls_version("example.com", ssl.TLSVersion.TLSv1_2) is True
    assert used[0].minimum_version == used[0].maximum_version == ssl.TLSVersion.TLSv1_2


def test_tls_probe_lets_very_old_servers_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    used = fake_handshake(monkeypatch)

    network.probe_tls_version("example.com", ssl.TLSVersion.TLSv1_2)

    assert used[0].options & network.OP_LEGACY_SERVER_CONNECT


def ssl_error(reason: str) -> ssl.SSLError:
    error = ssl.SSLError(reason)
    error.reason = reason  # Python only fills this in for real handshakes
    return error


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ssl_error("TLSV1_ALERT_PROTOCOL_VERSION"), False),
        (ConnectionResetError(), False),
        (ssl_error("NO_PROTOCOLS_AVAILABLE"), None),
    ],
)
def test_tls_version_that_does_not_connect(
    monkeypatch: pytest.MonkeyPatch, error: Exception, expected: bool | None
) -> None:
    fake_handshake(monkeypatch, error)

    result = network.probe_tls_version("example.com", ssl.TLSVersion.TLSv1_2)

    assert result is expected


def fake_dns(monkeypatch: pytest.MonkeyPatch, records: dict[str, list[str]]) -> None:
    """Answer TXT lookups from a fixed table of name -> records."""

    def resolve(name: str, kind: str, lifetime: float) -> dns.rrset.RRset:
        if name not in records:
            raise dns.resolver.NXDOMAIN
        return dns.rrset.from_text(name, 60, "IN", kind, *records[name])

    monkeypatch.setattr(dns.resolver, "resolve", resolve)


def test_spf_is_found_between_other_records(monkeypatch: pytest.MonkeyPatch) -> None:
    # DNS stores long text in pieces, which belong together without a space.
    records = ['"site-verification=abc"', '"v=spf1 ip4:192.0." "2.1 -all"']
    fake_dns(monkeypatch, {"example.com.": records})

    assert network.fetch_spf("example.com") == {
        "example.com": ["v=spf1 ip4:192.0.2.1 -all"]
    }
    assert network.fetch_spf("other.example") == {"other.example": []}


def test_spf_of_other_domains_is_looked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    records = {
        "example.com.": ['"v=spf1 include:A.example. redirect=b.example"'],
        "a.example.": ['"v=spf1 include:gone.example include:%{i}.example ~all"'],
        "b.example.": ['"v=spf1 include:example.com include:typo..example -all"'],
    }
    fake_dns(monkeypatch, records)

    assert network.fetch_spf("example.com") == {
        "example.com": ["v=spf1 include:A.example. redirect=b.example"],
        "a.example": ["v=spf1 include:gone.example include:%{i}.example ~all"],
        "b.example": ["v=spf1 include:example.com include:typo..example -all"],
        "gone.example": [],
        "typo..example": [],
    }


def test_spf_stops_looking_up_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []

    def text_records(name: str) -> list[str]:
        asked.append(name)
        return [f"v=spf1 include:a.{name} include:b.{name} -all"]

    monkeypatch.setattr(network, "_text_records", text_records)

    found = network.fetch_spf("example.com")

    assert len(asked) == 12
    assert check_spf("example.com", found).status is Status.FAIL


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ({}, "shop.example.co.uk"),
        (
            {"shop.example.co.uk": "p=none", "example.co.uk": "p=none"},
            "shop.example.co.uk",
        ),
        ({"example.co.uk": "p=none"}, "example.co.uk"),
        # The highest domain counts, but not an ending that is marked with psd=y.
        ({"example.co.uk": "p=none", "co.uk": "p=none"}, "co.uk"),
        ({"example.co.uk": "p=none", "co.uk": "p=none; psd=y"}, "example.co.uk"),
        ({"co.uk": "p=none; psd=y"}, "co.uk"),
        ({"example.co.uk": "p=none; psd=n", "co.uk": "p=none"}, "example.co.uk"),
    ],
)
def test_dmarc_of_a_parent_domain(
    monkeypatch: pytest.MonkeyPatch, records: dict[str, str], expected: str
) -> None:
    fake_dns(
        monkeypatch,
        {f"_dmarc.{name}.": [f'"v=DMARC1; {tags}"'] for name, tags in records.items()},
    )

    found = network.fetch_dmarc("shop.example.co.uk")

    assert found.domain == expected
    assert len(found.records) == min(len(records), 1)


@pytest.mark.parametrize(
    ("host", "zone", "expected"),
    [
        ("example.com", "example.com.", "example.com"),
        ("www.example.com", "example.com.", "example.com"),
        ("shop.example.co.uk", "example.co.uk.", "example.co.uk"),
        ("shop.example.de", "de.", "example.de"),
        ("nas.local", ".", None),
        ("www.com", "www.com.", "www.com"),
    ],
)
def test_domain_of_a_website(
    monkeypatch: pytest.MonkeyPatch, host: str, zone: str, expected: str | None
) -> None:
    monkeypatch.setattr(
        dns.resolver,
        "zone_for_name",
        lambda host, resolver, lifetime: dns.name.from_text(zone),
    )

    assert network.find_domain(host) == expected


@pytest.mark.parametrize("host", ["192.0.2.1", "2001:db8::1", "localhost"])
def test_no_dns_lookup_without_a_domain(host: str) -> None:
    assert network.find_domain(host) is None


def test_dnssec_records(monkeypatch: pytest.MonkeyPatch) -> None:
    end = "20270101000000 20261201000000"
    records = {
        "DS": [
            f"example.com. 60 IN DS 12345 13 2 {'ab' * 32}",
            f"example.com. 60 IN RRSIG DS 13 1 60 {end} 1 com. AAAA",
        ],
        "DNSKEY": [
            "example.com. 60 IN DNSKEY 257 3 13 AAAA",
            f"example.com. 60 IN RRSIG DNSKEY 13 2 60 {end} 2 example.com. AAAA",
        ],
        "SOA": [
            "example.com. 60 IN SOA ns.example.com. admin.example.com. 1 2 3 4 5",
            f"example.com. 60 IN RRSIG SOA 13 2 60 {end} 3 example.com. AAAA",
        ],
    }
    asked = []

    def answer(query: dns.message.Message, *_: object, **__: object) -> object:
        asked.append(query)
        response = dns.message.make_response(query)
        if query.question[0].name.to_text() == "example.com.":
            lines = records[dns.rdatatype.to_text(query.question[0].rdtype)]
            for line in lines:
                name, ttl, rdclass, rdtype, data = line.split(maxsplit=4)
                response.answer.append(
                    dns.rrset.from_text(name, int(ttl), rdclass, rdtype, data)
                )
        return dns.message.from_wire(response.to_wire())  # as if it was received

    monkeypatch.setattr(dns.query, "udp", answer)

    found = network.fetch_dnssec("example.com")

    assert found.zone == "example.com."
    assert [ds.key_tag for ds in found.ds] == [12345]
    assert len(found.keys) == 1
    # Not the signature of the DS record, because the zone above makes that one.
    assert [signature.key_tag for signature in found.signatures] == [2, 3]
    # Ask for signatures, and for the answer even when they are wrong.
    assert all(query.ednsflags & dns.flags.DO for query in asked)
    assert all(query.flags & dns.flags.CD for query in asked)


SITE = httpx.URL("https://user:pw@example.com:8443/shop?id=1#top")


def test_file_answers_without_reading_the_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.method == "HEAD"
        assert request.url.path in ("/.env", "/moved")
        assert request.url.port == 8443
        assert not request.url.query
        if request.url.path == "/moved":
            return redirect("https://other.example/")
        headers = {"Content-Type": "text/plain", "Content-Length": "512"}
        return httpx.Response(200, headers=headers)

    fake_site(monkeypatch, answer)
    monkeypatch.setattr(network, "PAUSE", 0)

    assert network.fetch_file_answers(SITE, ["/.env", "/moved"]) == {
        "/.env": FileAnswer(200, "text/plain", 512),
        "/moved": FileAnswer(301, "", None),
    }


def test_server_without_head(monkeypatch: pytest.MonkeyPatch) -> None:
    def contents() -> Iterator[bytes]:
        raise AssertionError("the contents of the file were read")
        yield b""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "HEAD":
            return httpx.Response(405)
        return httpx.Response(200, content=contents())

    fake_site(monkeypatch, answer)

    assert network.fetch_file_answers(SITE, ["/.env"]) == {"/.env": FileAnswer(200)}


@pytest.mark.parametrize("size", ["-1", "ten", "\u00b2", "9" * 5000])
def test_impossible_file_size(monkeypatch: pytest.MonkeyPatch, size: str) -> None:
    headers = [(b"Content-Length", size.encode())]
    fake_site(monkeypatch, lambda request: httpx.Response(200, headers=headers))

    assert network.fetch_file_answers(SITE, ["/.env"])["/.env"].size is None


def test_file_search_stops_when_the_site_does_not_want_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path == "/busy":
            return httpx.Response(429)
        if request.url.path == "/ok":
            return httpx.Response(404)
        raise httpx.ReadError("connection reset")

    fake_site(monkeypatch, answer)
    monkeypatch.setattr(network, "PAUSE", 0)

    answers = network.fetch_file_answers(SITE, ["/a", "/b", "/ok", "/busy", "/c"])
    assert list(answers) == ["/ok", "/busy"]
    assert asked == ["/a", "/b", "/ok", "/busy"]

    asked.clear()
    assert network.fetch_file_answers(SITE, ["/a", "/b", "/c", "/ok"]) == {}
    assert asked == ["/a", "/b", "/c"]


def test_only_public_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    addresses = {
        "10.0.0.1": socket.AF_INET,
        "127.0.0.1": socket.AF_INET,
        "169.254.169.254": socket.AF_INET,
        "224.0.0.1": socket.AF_INET,
        "8.8.8.8": socket.AF_INET,
        "8.8.4.4": socket.AF_INET,
        "::1": socket.AF_INET6,
        "fd00::1": socket.AF_INET6,
        "2606:4700::1111": socket.AF_INET6,
    }
    answer = [(f, 0, 0, "", (a, 0)) for a, f in addresses.items()]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: answer)

    found = network.find_public_addresses("example.com")

    assert found == ["8.8.8.8", "2606:4700::1111"]


def test_open_port_gets_no_data(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "PAUSE", 0)
    with (
        socket.create_server(("127.0.0.1", 0)) as server,
        socket.create_server(("127.0.0.1", 0)) as other,
    ):
        port = server.getsockname()[1]
        closed_port = other.getsockname()[1]
        other.close()

        assert network.find_open_ports("127.0.0.1", [closed_port, port]) == {port}

        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            assert connection.recv(100) == b""


def test_ports_without_a_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def connect(*args: object, **kwargs: object) -> None:
        raise OSError(errno.ENETUNREACH, "Network is unreachable")

    monkeypatch.setattr(socket, "create_connection", connect)

    assert network.find_open_ports("2606:4700::1111", [1, 2]) is None


@pytest.mark.parametrize(
    ("page", "title"),
    [
        (
            b"<html><TITLE lang=en>\n Index of&#32;/a &amp; b\n</TITLE>",
            "Index of /a & b",
        ),
        (b"<title>caf\xe9</title>", "caf\ufffd"),
        (b"<title>never closed", "never closed"),
        (b"no title", ""),
        (b"", ""),
        (b" " * network.MAX_PAGE_START + b"<title>too late</title>", ""),
    ],
)
def test_title_of_a_page(
    monkeypatch: pytest.MonkeyPatch, page: bytes, title: str
) -> None:
    fake_site(monkeypatch, lambda request: httpx.Response(200, content=iter([page])))

    answers = network.fetch_page_answers(SITE, ["/a/"])

    assert answers == {"/a/": PageAnswer(200, title)}


def test_nothing_is_read_after_the_title(monkeypatch: pytest.MonkeyPatch) -> None:
    def page() -> Iterator[bytes]:
        yield b"<title>PHP 8.4.1 - php"
        yield b"info()</title>"
        raise AssertionError("the rest of the page was read")

    fake_site(monkeypatch, lambda request: httpx.Response(200, content=page()))

    answers = network.fetch_page_answers(SITE, ["/info.php"])

    assert answers["/info.php"].title == "PHP 8.4.1 - phpinfo()"


def test_error_page_and_redirect_are_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def page() -> Iterator[bytes]:
        raise AssertionError("the page was read")
        yield b""

    pages = {
        "/a": httpx.Response(404, content=page()),
        "/b": httpx.Response(302, headers={"Location": "/login"}, content=page()),
    }
    fake_site(monkeypatch, lambda request: pages[request.url.path])
    monkeypatch.setattr(network, "PAUSE", 0)

    answers = network.fetch_page_answers(SITE, ["/a", "/b"])

    assert answers == {"/a": PageAnswer(404), "/b": PageAnswer(302)}
