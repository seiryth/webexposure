"""The deep check as a whole. The most important part is what it must not contact."""

import json
import secrets

import httpx
import pytest

from webexposure import cli, network, ownership, scan
from webexposure.checks.files import FILES
from webexposure.checks.pages import FOLDERS, PAGES
from webexposure.findings import Finding, Status

KEY = bytes(range(32))
Pages = dict[str, httpx.Response]


def proof_of(domain: str) -> dict[str, list[str]]:
    token = ownership.token_for(KEY, domain)
    return {ownership.record_name(domain): [f"token={token}"]}


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> Pages:
    """Pages of the internet. All other addresses give a 404. A test can add some."""
    return {}


@pytest.fixture(autouse=True)
def port_checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the hosts whose ports are checked, without connecting to them."""
    hosts: list[str] = []

    def check(host: str) -> list[Finding]:
        hosts.append(host)
        return [Finding("Open Ports", Status.PASS, "Fine.")]

    monkeypatch.setattr(cli, "check_ports_of", check)
    return hosts


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch, pages: Pages) -> list[str]:
    """Record all requests. Only example.com and its subdomains have proof."""
    seen: list[str] = []
    real_client = httpx.Client

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url}")
        return pages.get(str(request.url), httpx.Response(404))

    def client(**kwargs: object) -> httpx.Client:
        return real_client(transport=httpx.MockTransport(answer), **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(network, "PAUSE", 0)
    monkeypatch.setenv("WEBEXPOSURE_KEY", KEY.hex())
    monkeypatch.setattr(cli, "find_domain", lambda host: ".".join(host.split(".")[-2:]))
    monkeypatch.setattr(
        cli, "fetch_text_records", lambda names: proof_of("example.com")
    )
    return seen


def file_requests(requests: list[str], site: str) -> list[str]:
    return [r for r in requests if r.startswith(f"HEAD {site}/")]


def test_exposed_file_is_found(
    pages: Pages, requests: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pages["https://example.com/.env"] = httpx.Response(200, text="PASSWORD=secret")

    assert cli.main(["--deep", "https://example.com/shop?id=1"]) == 1

    out = capsys.readouterr().out
    assert "public and deep check of" in out
    assert "Anyone can download /.env (15 bytes)" in out
    assert "secret" not in out
    page_requests = [r for r in requests if r.startswith("GET https://example.com/")]
    assert len(page_requests) == 1 + len(FOLDERS) + len(PAGES)
    # Every file once, and one made-up name for the file that was found.
    assert len(file_requests(requests, "https://example.com")) == len(FILES) + 1


def test_nothing_is_sent_without_proof(
    requests: list[str], port_checks: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["--deep", "www.example.net"]) == 2

    assert requests == port_checks == []
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "webexposure --verify example.net" in captured.err


@pytest.mark.parametrize("target", ["192.0.2.1", "http://192.168.1.1", "printer"])
def test_other_computers_need_a_domain(
    requests: list[str], monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    monkeypatch.setattr(cli, "find_domain", lambda host: None)

    assert cli.main(["--deep", target]) == 2
    assert requests == []


def test_public_check_never_does_a_deep_check(
    requests: list[str], port_checks: list[str]
) -> None:
    cli.main(["example.com"])

    assert requests == ["GET https://example.com"]
    assert port_checks == []


def test_deep_check_is_done_where_the_site_ends_up(
    pages: Pages, requests: list[str], port_checks: list[str]
) -> None:
    pages["https://example.com"] = httpx.Response(
        301, headers={"Location": "https://www.example.com/en/"}
    )

    cli.main(["--deep", "example.com"])

    assert len(file_requests(requests, "https://www.example.com")) == len(FILES)
    assert file_requests(requests, "https://example.com") == []
    assert port_checks == ["www.example.com"]


def test_redirect_to_somebody_else(
    pages: Pages,
    requests: list[str],
    port_checks: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    elsewhere = {"Location": "https://example.net/"}
    pages["https://example.com"] = httpx.Response(301, headers=elsewhere)
    pages["https://example.com/.env"] = httpx.Response(301, headers=elsewhere)

    cli.main(["--deep", "example.com"])

    # The normal check opens the page, like every visitor does. Nothing more.
    files = file_requests(requests, "https://example.com")
    assert len(files) == len(FILES)
    others = [r for r in requests if httpx.URL(r.split()[1]).host != "example.com"]
    assert others == ["GET https://example.net/"]
    assert port_checks == ["example.com"]
    captured = capsys.readouterr()
    assert "No deep check of example.net" in captured.err
    # The report says which site each check is about.
    title = "public check of https://example.net/, deep check of https://example.com\n"
    assert title in captured.out


def test_site_that_cannot_be_loaded(
    monkeypatch: pytest.MonkeyPatch,
    requests: list[str],
    port_checks: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    def refuse(url: str, user_agent: str) -> httpx.Response:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(cli, "fetch", refuse)

    assert cli.main(["--deep", "--json", "-", "example.com"]) == 2

    assert requests == port_checks == []
    captured = capsys.readouterr()
    assert "The deep check was skipped." in captured.err
    assert json.loads(captured.out)["deep_check_url"] is None


def test_checked_site_in_json(
    requests: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["--deep", "--json", "-", "https://me:secret@example.com:8443/a?b=c#d"])

    out = capsys.readouterr().out
    assert json.loads(out)["deep_check_url"] == "https://example.com:8443"


@pytest.mark.parametrize("host", ["localhost:8000", "127.0.0.1", "[::1]:8000"])
def test_own_computer_needs_no_proof(
    requests: list[str],
    port_checks: list[str],
    monkeypatch: pytest.MonkeyPatch,
    host: str,
) -> None:
    def fail(host: str) -> str:
        raise AssertionError("no DNS lookup is needed")

    monkeypatch.setattr(cli, "find_domain", fail)

    cli.main(["--deep", f"http://{host}"])

    assert len(file_requests(requests, f"http://{host}")) == len(FILES)
    assert port_checks == []  # open here doesn't mean open to the internet


def test_site_that_answers_everything(
    requests: list[str], monkeypatch: pytest.MonkeyPatch, pages: Pages
) -> None:
    monkeypatch.setattr(secrets, "token_hex", lambda size: "word")
    site = httpx.URL("https://example.com")
    for path in [*FILES, "/.word", "/word.zip"]:
        pages[f"https://example.com{path}"] = httpx.Response(200, text="Hello")

    findings = scan.check_files_of(site)

    # ".env" and "backup.zip" are unclear, because "/.word" and "/word.zip" exist too.
    failed = [f.message for f in findings if f.status.value == "FAIL"]
    assert not any("/.env " in m or "/backup.zip" in m for m in failed)
    assert any("/backup.sql" in m for m in failed)
    assert len(requests) == len(set(requests))  # no name is asked for twice


def test_ports_can_be_skipped(
    requests: list[str], port_checks: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["--deep", "--skip-ports", "example.com"])

    assert len(file_requests(requests, "https://example.com")) == len(FILES)
    assert port_checks == []
    assert "Open Ports" not in capsys.readouterr().out


def test_skipping_ports_needs_the_deep_check(requests: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["--skip-ports", "example.com"])

    assert error.value.code == 2
    assert requests == []
