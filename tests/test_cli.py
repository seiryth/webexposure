import httpx

from webexposure import cli

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Server": "nginx",
}


def fake_fetch(status=200, headers=None):
    def _fetch(url):
        return httpx.Response(
            status, headers=headers or {}, request=httpx.Request("GET", url)
        )

    return _fetch


def test_good_site_exits_0(monkeypatch, capsys):
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=GOOD_HEADERS))
    assert cli.main(["example.com"]) == 0
    assert "0 failed" in capsys.readouterr().out


def test_no_headers_exits_1(monkeypatch):
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers={}))

    assert cli.main(["example.com"]) == 1


def test_unreachable_site_exits_2(monkeypatch, capsys):
    def fake_fetch_error(url):
        raise httpx.ConnectError("boom")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)

    assert cli.main(["example.com"]) == 2
    assert "boom" in capsys.readouterr().err


def test_http_404_warns_on_stderr(monkeypatch, capsys):
    monkeypatch.setattr(cli, "fetch", fake_fetch(status=404, headers=GOOD_HEADERS))

    cli.main(["example.com"])

    assert "Warning:" in capsys.readouterr().err


def test_version_prints_version(capsys):
    import pytest

    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert cli.__version__ in capsys.readouterr().out
