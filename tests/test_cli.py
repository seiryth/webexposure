from collections.abc import Callable

import httpx
import pytest

from webexposure import __version__, cli


def fake_fetch(
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> Callable[[str], httpx.Response]:
    def _fetch(url: str) -> httpx.Response:
        return httpx.Response(
            status,
            headers=headers or {},
            request=httpx.Request("GET", url),
        )

    return _fetch


def test_good_site_exits_0(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    good_headers: dict[str, str],
) -> None:
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=good_headers))
    assert cli.main(["example.com"]) == 0
    assert "0 failed" in capsys.readouterr().out


def test_no_headers_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers={}))

    assert cli.main(["example.com"]) == 1


def test_unreachable_site_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake_fetch_error(url: str) -> httpx.Response:
        raise httpx.ConnectError("boom")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)

    assert cli.main(["example.com"]) == 2
    assert "Could not reach https://example.com" in capsys.readouterr().err


def test_http_404_warns_on_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    good_headers: dict[str, str],
) -> None:
    monkeypatch.setattr(cli, "fetch", fake_fetch(status=404, headers=good_headers))

    cli.main(["example.com"])

    assert "Warning:" in capsys.readouterr().err


def test_version_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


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

    assert cli.fetch_http_redirect_target("example.com") == "https://www.example.com/"


def test_relative_redirect_is_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    routes = {
        "http://example.com": redirect("/home"),
        "http://example.com/home": httpx.Response(200),
    }
    monkeypatch.setattr(httpx, "get", fake_get(routes))

    assert cli.fetch_http_redirect_target("example.com") == "http://example.com/home"


def test_redirect_loop_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    routes = {"http://example.com": redirect("http://example.com")}
    monkeypatch.setattr(httpx, "get", fake_get(routes))

    assert cli.fetch_http_redirect_target("example.com") == "http://example.com"


def test_closed_http_port_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "get", refuse)

    assert cli.fetch_http_redirect_target("example.com") is None
