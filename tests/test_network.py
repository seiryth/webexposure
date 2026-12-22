from collections.abc import Callable

import httpx
import pytest

from webexposure import network


def fake_get(routes: dict[str, httpx.Response]) -> Callable[..., httpx.Response]:
    """Stand-in for httpx.get that answers from a fixed table of URL -> response."""

    def _get(url: str, **kwargs: object) -> httpx.Response:
        response = routes[url]
        response.request = httpx.Request("GET", url)
        return response

    return _get


def redirect(location: str) -> httpx.Response:
    return httpx.Response(301, headers={"Location": location})


def test_redirect_chain_ending_on_https(monkeypatch: pytest.MonkeyPatch) -> None:
    routes = {
        "http://example.com": redirect("http://www.example.com/"),
        "http://www.example.com/": redirect("https://www.example.com/"),
    }
    monkeypatch.setattr(httpx, "get", fake_get(routes))

    assert (
        network.fetch_http_redirect_target("example.com") == "https://www.example.com/"
    )


def test_relative_redirect_is_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    routes = {
        "http://example.com": redirect("/home"),
        "http://example.com/home": httpx.Response(200),
    }
    monkeypatch.setattr(httpx, "get", fake_get(routes))

    assert (
        network.fetch_http_redirect_target("example.com") == "http://example.com/home"
    )


def test_redirect_loop_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    routes = {"http://example.com": redirect("http://example.com")}
    monkeypatch.setattr(httpx, "get", fake_get(routes))

    assert network.fetch_http_redirect_target("example.com") == "http://example.com"


def test_closed_http_port_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "get", refuse)

    assert network.fetch_http_redirect_target("example.com") is None
