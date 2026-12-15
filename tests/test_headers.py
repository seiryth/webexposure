from webexposure.checks.headers import check_headers
from webexposure.cli import normalise_target
from webexposure.findings import Status


def status_of(findings, check):
    return next(f.status for f in findings if f.check == check)


GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Server": "nginx",
}


def test_well_configured_site_passes_everything():
    findings = check_headers(GOOD_HEADERS)
    assert all(f.status is Status.PASS for f in findings)


def test_no_headers_at_all():
    findings = check_headers({})
    assert status_of(findings, "Strict-Transport-Security") is Status.FAIL
    assert status_of(findings, "X-Content-Type-Options") is Status.FAIL
    assert status_of(findings, "Content-Security-Policy") is Status.WARN
    assert status_of(findings, "X-Frame-Options") is Status.WARN
    assert status_of(findings, "Referrer-Policy") is Status.WARN


def test_header_names_are_case_insensitive():
    findings = check_headers({"x-content-type-options": "NOSNIFF"})
    assert status_of(findings, "X-Content-Type-Options") is Status.PASS


def test_short_hsts_max_age_is_a_warning():
    findings = check_headers({"Strict-Transport-Security": "max-age=3600"})
    assert status_of(findings, "Strict-Transport-Security") is Status.WARN


def test_hsts_without_max_age_fails():
    findings = check_headers({"Strict-Transport-Security": "includeSubDomains"})
    assert status_of(findings, "Strict-Transport-Security") is Status.FAIL


def test_unsafe_inline_csp_is_a_warning():
    findings = check_headers(
        {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    )
    assert status_of(findings, "Content-Security-Policy") is Status.WARN


def test_x_frame_options_alone_is_enough():
    findings = check_headers({"X-Frame-Options": "sameorigin"})
    assert status_of(findings, "X-Frame-Options") is Status.PASS


def test_server_version_is_reported():
    findings = check_headers({"Server": "Apache/2.4.41 (Ubuntu)"})
    assert status_of(findings, "Server") is Status.WARN


def test_server_without_version_is_not_reported():
    findings = check_headers({"Server": "cloudflare"})
    assert not any(f.check == "Server" for f in findings)


def test_x_powered_by_is_reported():
    findings = check_headers({"X-Powered-By": "PHP/8.1.2"})
    assert status_of(findings, "X-Powered-By") is Status.WARN


def test_normalise_target():
    assert normalise_target("example.com") == "https://example.com"
    assert normalise_target("  example.com ") == "https://example.com"
    assert normalise_target("http://example.com") == "http://example.com"
