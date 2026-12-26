import httpx
import pytest

from webexposure import scan
from webexposure.checks.tls import CertificateResult
from webexposure.findings import Status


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

    monkeypatch.setattr(scan, "fetch_certificate", certificate)
    monkeypatch.setattr(scan, "fetch_http_redirect_target", redirect)
    monkeypatch.setattr(scan, "probe_tls_version", tls_version)
    return seen


@pytest.mark.parametrize("url", ["https://example.com", "http://example.com:80"])
def test_standard_ports_run_every_https_check(
    contacted: set[tuple[str, str, int]], url: str
) -> None:
    scan.check_https(httpx.URL(url))

    assert contacted == {
        ("certificate", "example.com", 443),
        ("redirect", "example.com", 80),
        ("tls version", "example.com", 443),
    }


def test_custom_https_port_is_the_one_checked(
    contacted: set[tuple[str, str, int]],
) -> None:
    scan.check_https(httpx.URL("https://example.com:8443"))

    assert contacted == {
        ("certificate", "example.com", 8443),
        ("tls version", "example.com", 8443),
    }


def test_custom_http_port_is_the_one_checked(
    contacted: set[tuple[str, str, int]],
) -> None:
    scan.check_https(httpx.URL("http://example.com:8080"))

    assert contacted == {("redirect", "example.com", 8080)}


def test_https_checks_use_the_same_name_as_the_page_request(
    contacted: set[tuple[str, str, int]],
) -> None:
    # Python's own conversion turns this into "fass.de", which is another domain.
    scan.check_https(httpx.URL("https://faß.de:8443"))

    assert {host for _, host, _ in contacted} == {"xn--fa-hia.de"}


def test_old_tls_next_to_modern_tls_is_only_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scan, "probe_tls_version", lambda host, version, port: True)

    finding = scan.check_tls_versions_of("example.com", 443)

    assert finding.status is Status.WARN
