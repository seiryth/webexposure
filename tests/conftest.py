from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from webexposure import scan
from webexposure.checks.dnssec import DnssecRecords
from webexposure.checks.mail import MailRecords
from webexposure.checks.tls import CertificateResult
from webexposure.findings import Finding, Status

# Every name that a check can have in the report. Scripts that read the JSON report
# use them, so changing one means raising format_version (see report.json_report).
CHECK_NAMES = {
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Server",
    "X-Powered-By",
    "Cookies",
    "Cookie Secure",
    "Cookie HttpOnly",
    "Cookie SameSite",
    "TLS Certificate",
    "HTTPS Redirect",
    "Old TLS Versions",
    "SPF",
    "DMARC",
    "DNSSEC",
    "Exposed Files",
    "Directory Listings",
    "Admin Pages",
    "Open Ports",
}


@pytest.fixture(scope="session", autouse=True)
def only_known_check_names() -> Iterator[None]:
    """Make every test fail that gets a finding with a name that isn't in the list."""
    original = Finding.__init__

    def init(self: Finding, check: str, status: Status, message: str) -> None:
        assert check in CHECK_NAMES, f"'{check}' is not in CHECK_NAMES"
        original(self, check, status, message)

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(Finding, "__init__", init)
        yield


@pytest.fixture
def good_headers() -> dict[str, str]:
    """Headers from a well-configured site; every check should pass."""
    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Server": "nginx",
    }


@pytest.fixture(autouse=True)
def healthy_site(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep CLI tests offline: fake the HTTPS and DNS calls with a healthy site.

    A test can override any of these with its own monkeypatch.setattr(scan, ...).
    """
    in_90_days = datetime.now(UTC) + timedelta(days=90)
    monkeypatch.setattr(
        scan,
        "fetch_certificate",
        lambda host, port: CertificateResult(not_after=in_90_days),
    )
    monkeypatch.setattr(
        scan,
        "fetch_http_redirect_target",
        lambda host, port, user_agent: f"https://{host}/",
    )
    monkeypatch.setattr(scan, "probe_tls_version", lambda host, version, port: False)
    monkeypatch.setattr(scan, "find_domain", lambda host: host)
    monkeypatch.setattr(scan, "fetch_spf", lambda domain: {domain: ["v=spf1 -all"]})
    monkeypatch.setattr(
        scan,
        "fetch_dmarc",
        lambda domain: MailRecords(domain, ["v=DMARC1; p=reject"]),
    )
    monkeypatch.setattr(
        scan, "fetch_dnssec", lambda domain: DnssecRecords(f"{domain}.", [], [], [])
    )
