import httpx
import pytest

from webexposure import __version__, cli


def fake_fetch(status=200, headers=None):
    def _fetch(url):
        return httpx.Response(
            status, headers=headers or {}, request=httpx.Request("GET", url)
        )

    return _fetch


def test_good_site_exits_0(monkeypatch, capsys, good_headers):
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=good_headers))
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
    assert "Could not reach https://example.com" in capsys.readouterr().err


def test_http_404_warns_on_stderr(monkeypatch, capsys, good_headers):
    monkeypatch.setattr(cli, "fetch", fake_fetch(status=404, headers=good_headers))

    cli.main(["example.com"])

    assert "Warning:" in capsys.readouterr().err


def test_version_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out
