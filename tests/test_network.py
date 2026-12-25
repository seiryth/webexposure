import socket
import ssl
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from functools import partial
from threading import Event

import httpx
import pytest

from webexposure import USER_AGENT, network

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
