import socket

import dns.rdata
import dns.resolver
import httpx
import pytest
from dns.rdtypes.ANY.DS import DS

from webexposure import scan
from webexposure.checks.dnssec import DnssecRecords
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


def test_dns_is_checked_for_the_domain_the_user_asked_about(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = []

    def find_domain(host: str) -> None:
        asked.append(host)

    monkeypatch.setattr(scan, "find_domain", find_domain)
    first = httpx.Response(301, request=httpx.Request("GET", "https://example.com"))
    last = httpx.Response(
        200, request=httpx.Request("GET", "https://other.example"), history=[first]
    )

    findings = scan.check_page(last)

    assert asked == ["example.com"]
    assert not {"SPF", "DMARC", "DNSSEC"} & {f.check for f in findings}


@pytest.mark.parametrize(
    "broken", ["find_domain", "fetch_spf", "fetch_dmarc", "fetch_dnssec"]
)
def test_dns_problem_is_only_a_warning(
    monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    def fail(name: str) -> None:
        raise dns.resolver.NoNameservers

    monkeypatch.setattr(scan, broken, fail)

    statuses = [f.status for f in scan.check_domain("example.com")]

    assert len(statuses) == 3
    assert Status.WARN in statuses
    assert Status.FAIL not in statuses


def test_dns_timeout_has_a_short_message(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(domain: str) -> None:
        raise dns.resolver.LifetimeTimeout

    monkeypatch.setattr(scan, "fetch_spf", fail)

    finding = scan.check_spf_of("example.com")

    assert finding.message == "Could not check: no answer from DNS."


def test_dns_server_error_has_a_short_message(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(domain: str) -> None:
        raise dns.resolver.NoNameservers

    monkeypatch.setattr(scan, "fetch_spf", fail)

    finding = scan.check_spf_of("example.com")

    assert finding.message == "Could not check: the DNS server failed."


@pytest.fixture
def broken_dnssec(monkeypatch: pytest.MonkeyPatch) -> None:
    ds = dns.rdata.from_text("IN", "DS", f"12345 13 2 {'ab' * 32}")
    assert isinstance(ds, DS)
    monkeypatch.setattr(
        scan, "fetch_dnssec", lambda domain: DnssecRecords(f"{domain}.", [ds], [], [])
    )


@pytest.mark.usefixtures("broken_dnssec")
def test_broken_dnssec_can_be_the_cause() -> None:
    findings = scan.find_cause(httpx.URL("https://example.com"))

    assert [(f.check, f.status) for f in findings] == [("DNSSEC", Status.FAIL)]


@pytest.mark.usefixtures("broken_dnssec")
def test_https_problem_is_the_cause_before_dnssec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        scan, "fetch_certificate", lambda host, port: CertificateResult(error="expired")
    )

    findings = scan.find_cause(httpx.URL("https://example.com"))

    assert "TLS Certificate" in {f.check for f in findings}
    assert "DNSSEC" not in {f.check for f in findings}


def test_unknown_cause(monkeypatch: pytest.MonkeyPatch) -> None:
    url = httpx.URL("https://example.com")
    assert scan.find_cause(url) == []

    monkeypatch.setattr(scan, "find_domain", lambda host: None)
    assert scan.find_cause(url) == []

    def fail(host: str) -> None:
        raise dns.resolver.NoNameservers

    monkeypatch.setattr(scan, "find_domain", fail)
    assert scan.find_cause(url) == []


def test_open_ports_are_compared_with_an_unlikely_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = []

    def find_open_ports(address: str, ports: list[int]) -> set[int] | None:
        asked.append((address, len(ports)))
        # The first address says yes to everything. The second has no route.
        return set(ports) if address == "192.0.2.1" else None

    monkeypatch.setattr(
        scan, "find_public_addresses", lambda host: ["192.0.2.1", "2001:db8::1"]
    )
    monkeypatch.setattr(scan, "find_open_ports", find_open_ports)

    [finding] = scan.check_ports_of("example.com")

    assert finding.status is Status.WARN
    assert "every port seems to be open" in finding.message
    assert asked == [("192.0.2.1", 13), ("192.0.2.1", 1), ("2001:db8::1", 13)]


def test_ports_without_a_public_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "find_public_addresses", lambda host: [])

    [finding] = scan.check_ports_of("example.com")

    assert finding.status is Status.WARN
    assert "no public address" in finding.message


def test_ports_of_a_host_without_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(host: str) -> list[str]:
        raise socket.gaierror("name not known")

    monkeypatch.setattr(scan, "find_public_addresses", fail)

    [finding] = scan.check_ports_of("example.com")

    assert finding.message == "Could not check: name not known"
