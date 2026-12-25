import errno
import io
import os
import ssl
import sys
from collections.abc import Callable

import httpx
import pytest

from webexposure import USER_AGENT, __version__, cli
from webexposure.browsers import BROWSERS
from webexposure.checks.tls import CertificateResult
from webexposure.findings import Finding, Status


def fake_fetch(
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> Callable[[str, str], httpx.Response]:
    def _fetch(url: str, user_agent: str) -> httpx.Response:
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
    def fake_fetch_error(url: str, user_agent: str) -> httpx.Response:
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
        lambda host, port: CertificateResult(error="certificate has expired"),
    )

    assert cli.main(["example.com"]) == 1
    assert "certificate has expired" in capsys.readouterr().out


def test_https_check_that_cannot_connect_does_not_stop_the_report(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    good_headers: dict[str, str],
) -> None:
    def time_out(host: str, version: object, port: int) -> bool:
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
    def fake_fetch_error(url: str, user_agent: str) -> httpx.Response:
        raise httpx.ConnectError("certificate verify failed")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)
    monkeypatch.setattr(
        cli,
        "fetch_certificate",
        lambda host, port: CertificateResult(error="certificate has expired"),
    )

    assert cli.main(["expired.example.com"]) == 1
    assert "Not trusted by browsers: certificate has expired" in capsys.readouterr().out


@pytest.fixture
def contacted(monkeypatch: pytest.MonkeyPatch) -> set[tuple[str, str, int]]:
    """Record which host and port each HTTPS check connects to."""
    seen: set[tuple[str, str, int]] = set()

    def certificate(host: str, port: int) -> CertificateResult:
        seen.add(("certificate", host, port))
        return CertificateResult(error="not important here")

    def redirect(host: str, port: int, user_agent: str) -> None:
        seen.add(("redirect", host, port))

    def tls_version(host: str, version: object, port: int) -> bool:
        seen.add(("tls version", host, port))
        return False

    monkeypatch.setattr(cli, "fetch_certificate", certificate)
    monkeypatch.setattr(cli, "fetch_http_redirect_target", redirect)
    monkeypatch.setattr(cli, "probe_tls_version", tls_version)
    return seen


@pytest.mark.parametrize("url", ["https://example.com", "http://example.com:80"])
def test_standard_ports_run_every_https_check(
    contacted: set[tuple[str, str, int]], url: str
) -> None:
    cli.check_https(httpx.URL(url))

    assert contacted == {
        ("certificate", "example.com", 443),
        ("redirect", "example.com", 80),
        ("tls version", "example.com", 443),
    }


def test_custom_https_port_is_the_one_checked(
    contacted: set[tuple[str, str, int]],
) -> None:
    cli.check_https(httpx.URL("https://example.com:8443"))

    assert contacted == {
        ("certificate", "example.com", 8443),
        ("tls version", "example.com", 8443),
    }


def test_custom_http_port_is_the_one_checked(
    contacted: set[tuple[str, str, int]],
) -> None:
    cli.check_https(httpx.URL("http://example.com:8080"))

    assert contacted == {("redirect", "example.com", 8080)}


def test_https_checks_use_the_same_name_as_the_page_request(
    contacted: set[tuple[str, str, int]],
) -> None:
    # Python's own conversion turns this into "fass.de", which is another domain.
    cli.check_https(httpx.URL("https://faß.de:8443"))

    assert {host for _, host, _ in contacted} == {"xn--fa-hia.de"}


@pytest.mark.parametrize(
    "target",
    [
        "",
        "https://",
        "ftp://example.com",
        "example.com:abc",
        "example.com:0",
        "example.com:65536",
        "https://[::1",
        "a..b",
        "xn--",
        "a" * 70 + ".com",
    ],
)
def test_invalid_address_exits_2_with_a_message(
    capsys: pytest.CaptureFixture[str], target: str
) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main([target])

    assert exc.value.code == 2
    assert f"error: '{target}' " in capsys.readouterr().err


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("[::1]:8443", "https://[::1]:8443"),
        ("münchen.de", "https://xn--mnchen-3ya.de"),
        ("example.com/?next=http://x", "https://example.com/?next=http://x"),
        ("HTTP://example.com", "http://example.com"),
    ],
)
def test_valid_address_is_accepted(target: str, expected: str) -> None:
    assert str(cli.parse_target(target)) == expected


def test_redirect_to_an_invalid_address_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch_error(url: str, user_agent: str) -> httpx.Response:
        raise UnicodeError("label empty")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)

    assert cli.main(["example.com"]) == 2
    assert "Could not reach https://example.com" in capsys.readouterr().err


def test_server_with_only_old_tls_gets_a_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*args: object) -> httpx.Response:
        raise httpx.ConnectError("tlsv1 alert protocol version")

    def only_tls_1_0(host: str, version: ssl.TLSVersion, port: int) -> bool:
        return version.name == "TLSv1"

    monkeypatch.setattr(cli, "fetch", refuse)
    monkeypatch.setattr(cli, "fetch_certificate", refuse)
    monkeypatch.setattr(cli, "probe_tls_version", only_tls_1_0)

    assert cli.main(["old.example.com"]) == 1
    assert "Only accepts TLS 1.0" in capsys.readouterr().out


def test_old_tls_next_to_modern_tls_is_only_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "probe_tls_version", lambda host, version, port: True)

    finding = cli.check_tls_versions_of("example.com", 443)

    assert finding.status is Status.WARN


def test_hsts_is_not_trusted_on_a_page_served_over_http(
    monkeypatch: pytest.MonkeyPatch, good_headers: dict[str, str]
) -> None:
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=good_headers))

    assert cli.main(["https://example.com"]) == 0
    assert cli.main(["http://example.com"]) == 1


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("nginx/1.25 (Ubuntu) æøå ✓", "nginx/1.25 (Ubuntu) æøå ✓"),
        ("\x1b[2J", "\\x1b[2J"),  # clears the screen
        ("a\r\nb", "a\\r\\nb"),
        ("\x9b2J", "\\x9b2J"),  # the one-character form of \x1b[
        ("\u202eabc", "\\u202eabc"),  # shows the text after it in reverse
    ],
)
def test_safe_text(text: str, expected: str) -> None:
    assert cli.safe_text(text) == expected


def test_control_codes_from_the_site_are_not_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    headers = {"Server": "\x1b[2Jacme/1", "X-Powered-By": "\x1b[32mPHP"}
    monkeypatch.setattr(cli, "fetch", fake_fetch(headers=headers))

    cli.main(["example.com"])

    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b[2Jacme/1" in out


def test_control_codes_in_an_error_are_not_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch_error(url: str, user_agent: str) -> httpx.Response:
        raise httpx.RemoteProtocolError("bad answer: \x1b[2J")

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)

    assert cli.main(["example.com"]) == 2
    assert "\x1b" not in capsys.readouterr().err


def test_output_encoding_without_the_character_does_not_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # cp1252 is what Windows often uses when the output is saved to a file.
    output = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(output, encoding="cp1252"))
    monkeypatch.setattr(cli, "fetch", fake_fetch())
    monkeypatch.setattr(
        cli,
        "check_headers",
        lambda headers, https: [Finding("Server", Status.WARN, "acme ✓")],
    )

    assert cli.main(["example.com"]) == 0

    sys.stdout.flush()
    assert b"acme \\u2713" in output.getvalue()


@pytest.fixture
def sent_user_agents(monkeypatch: pytest.MonkeyPatch) -> set[str]:
    """Record the User-Agent of every page request."""
    seen: set[str] = set()

    def fetch(url: str, user_agent: str) -> httpx.Response:
        seen.add(user_agent)
        return httpx.Response(200, request=httpx.Request("GET", url))

    def redirect(host: str, port: int, user_agent: str) -> None:
        seen.add(user_agent)

    monkeypatch.setattr(cli, "fetch", fetch)
    monkeypatch.setattr(cli, "fetch_http_redirect_target", redirect)
    return seen


def test_no_browser_by_default(
    sent_user_agents: set[str], capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["example.com"])

    assert sent_user_agents == {USER_AGENT}
    assert "public check of https://example.com\n" in capsys.readouterr().out


@pytest.mark.parametrize("browser", sorted(BROWSERS))
def test_browser_option_still_identifies_webexposure(
    sent_user_agents: set[str], capsys: pytest.CaptureFixture[str], browser: str
) -> None:
    cli.main(["--browser", browser, "example.com"])

    # The page request and the redirect check must see the same site.
    assert sent_user_agents == {f"{BROWSERS[browser]} {USER_AGENT}"}
    assert f"example.com as {browser.capitalize()}\n" in capsys.readouterr().out


def test_unknown_browser_exits_2() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--browser", "netscape", "example.com"])

    assert exc.value.code == 2


def test_cookies_from_redirects_are_checked_without_showing_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fetch(url: str, user_agent: str) -> httpx.Response:
        request = httpx.Request("GET", url)
        first = httpx.Response(302, request=request)
        first.headers = httpx.Headers([("Set-Cookie", "PHPSESSID=secret1; Secure")])
        last = httpx.Response(200, request=request, history=[first])
        last.headers = httpx.Headers(
            [("Set-Cookie", "lang=secret2"), ("Set-Cookie", "theme=secret3; Secure")]
        )
        return last

    monkeypatch.setattr(cli, "fetch", fetch)

    assert cli.main(["example.com"]) == 1

    out = capsys.readouterr().out
    assert "[WARN]  Cookie Secure" in out
    assert "Missing on: lang." in out
    assert "[FAIL]  Cookie HttpOnly" in out
    assert "secret" not in out


def test_password_in_the_address_is_used_but_not_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    visited = []

    def fetch(url: str, user_agent: str) -> httpx.Response:
        visited.append(url)
        return httpx.Response(404, request=httpx.Request("GET", url))

    monkeypatch.setattr(cli, "fetch", fetch)

    cli.main(["https://bob:hunter2@example.com/home"])

    assert visited == ["https://bob:hunter2@example.com/home"]
    out, err = capsys.readouterr()
    assert "public check of https://example.com/home\n" in out
    assert "Warning: https://example.com/home answered" in err


def test_password_is_not_printed_when_the_site_cannot_be_reached(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(url: str, user_agent: str) -> httpx.Response:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(cli, "fetch", refuse)

    assert cli.main(["https://bob:hunter2@example.com"]) == 2
    assert "Could not reach https://example.com: refused" in capsys.readouterr().err


def test_long_address_from_a_redirect_is_shortened(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fetch(url: str, user_agent: str) -> httpx.Response:
        request = httpx.Request("GET", "https://example.com/" + "a" * 50_000)
        return httpx.Response(404, request=request)

    monkeypatch.setattr(cli, "fetch", fetch)

    cli.main(["example.com"])

    out, err = capsys.readouterr()
    assert len(out) + len(err) < 3000


def test_long_error_message_is_shortened(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_fetch_error(url: str, user_agent: str) -> httpx.Response:
        raise httpx.RemoteProtocolError("illegal header line: " + "a" * 50_000)

    monkeypatch.setattr(cli, "fetch", fake_fetch_error)

    assert cli.main(["example.com"]) == 2
    assert len(capsys.readouterr().err) < 500


def test_ctrl_c_stops_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def press_ctrl_c(url: str, user_agent: str) -> httpx.Response:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "fetch", press_ctrl_c)

    assert cli.main(["example.com"]) == 130
    assert capsys.readouterr().err == "Stopped.\n"


def test_output_that_nobody_reads_does_not_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # `webexposure example.com | head -1` closes the pipe before the report is done.
    read_end, write_end = os.pipe()
    os.close(read_end)
    with open(write_end, "w") as closed_pipe:
        monkeypatch.setattr(sys, "stdout", closed_pipe)
        monkeypatch.setattr(cli, "fetch", fake_fetch(headers={}))

        assert cli.main(["example.com"]) == 1  # the exit code still counts


def test_full_disk_is_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    class FullDisk(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(sys, "stdout", FullDisk())
    monkeypatch.setattr(cli, "fetch", fake_fetch())

    with pytest.raises(OSError, match="No space left"):
        cli.main(["example.com"])
