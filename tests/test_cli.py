from collections.abc import Callable

import httpx
import pytest

from webexposure import __version__, cli
from webexposure.checks.tls import CertificateResult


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


def test_https_problems_are_reported(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    good_headers: dict[str, str],
) -> None:
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=good_headers))
    monkeypatch.setattr(
        cli,
        "fetch_certificate",
        lambda host: CertificateResult(error="certificate has expired"),
    )

    assert cli.main(["example.com"]) == 1
    assert "certificate has expired" in capsys.readouterr().out


def test_https_check_that_cannot_connect_does_not_stop_the_report(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    good_headers: dict[str, str],
) -> None:
    def time_out(host: str, version: object) -> bool:
        raise TimeoutError("timed out")

    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=good_headers))
    monkeypatch.setattr(cli, "probe_tls_version", time_out)

    assert cli.main(["example.com"]) == 0
    out = capsys.readouterr().out
    assert "Could not check: timed out" in out
    assert "TLS Certificate Expiry" in out


def test_broken_certificate_is_reported_even_if_page_cannot_load(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake_fetch_error(url: str) -> httpx.Response:
        raise httpx.ConnectError("certificate verify failed")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)
    monkeypatch.setattr(
        cli,
        "fetch_certificate",
        lambda host: CertificateResult(error="certificate has expired"),
    )

    assert cli.main(["expired.example.com"]) == 1
    assert "Not trusted by browsers: certificate has expired" in capsys.readouterr().out
