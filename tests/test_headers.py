import pytest

from webexposure.checks.headers import check_headers
from webexposure.findings import Finding, Status


def status_of(findings: list[Finding], check: str) -> Status:
    return next(f.status for f in findings if f.check == check)


def test_well_configured_site_passes_everything(good_headers: dict[str, str]) -> None:
    findings = check_headers(good_headers)
    assert all(f.status is Status.PASS for f in findings)


def test_no_headers_at_all() -> None:
    findings = check_headers({})
    assert status_of(findings, "Strict-Transport-Security") is Status.FAIL
    assert status_of(findings, "X-Content-Type-Options") is Status.FAIL
    assert status_of(findings, "Content-Security-Policy") is Status.WARN
    assert status_of(findings, "X-Frame-Options") is Status.WARN
    assert status_of(findings, "Referrer-Policy") is Status.WARN


def test_header_names_are_case_insensitive() -> None:
    findings = check_headers({"x-content-type-options": "NOSNIFF"})
    assert status_of(findings, "X-Content-Type-Options") is Status.PASS


def test_short_hsts_max_age_is_a_warning() -> None:
    findings = check_headers({"Strict-Transport-Security": "max-age=3600"})
    assert status_of(findings, "Strict-Transport-Security") is Status.WARN


def test_hsts_without_max_age_fails() -> None:
    findings = check_headers({"Strict-Transport-Security": "includeSubDomains"})
    assert status_of(findings, "Strict-Transport-Security") is Status.FAIL


def test_unsafe_inline_csp_is_a_warning() -> None:
    findings = check_headers(
        {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    )
    assert status_of(findings, "Content-Security-Policy") is Status.WARN


def test_x_frame_options_alone_is_enough() -> None:
    findings = check_headers({"X-Frame-Options": "sameorigin"})
    assert status_of(findings, "X-Frame-Options") is Status.PASS


def test_server_version_is_reported() -> None:
    findings = check_headers({"Server": "Apache/2.4.41 (Ubuntu)"})
    assert status_of(findings, "Server") is Status.WARN


def test_server_without_version_is_not_reported() -> None:
    findings = check_headers({"Server": "cloudflare"})
    assert not any(f.check == "Server" for f in findings)


def test_x_powered_by_is_reported() -> None:
    findings = check_headers({"X-Powered-By": "PHP/8.1.2"})
    assert status_of(findings, "X-Powered-By") is Status.WARN


LONG_ENOUGH = "max-age=31536000"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("includeSubDomains; Max-Age = 31536000", Status.PASS),
        ('max-age="31536000"', Status.PASS),
        ("max-age=" + "9" * 5000, Status.PASS),
        ("max-age=0", Status.FAIL),
        ("not-max-age=31536000", Status.FAIL),
        # Sent twice: browsers use the first header.
        (f"max-age=0, {LONG_ENOUGH}", Status.FAIL),
        (f"{LONG_ENOUGH}, max-age=0", Status.PASS),
    ],
)
def test_hsts_values(value: str, expected: Status) -> None:
    findings = check_headers({"Strict-Transport-Security": value})
    assert status_of(findings, "Strict-Transport-Security") is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("includeSubDomains", "no valid max-age"),
        ("max-age=0", "max-age is 0"),
        ("max-age=2592000", "only 30 days"),
        ("max-age=15551999", "only 179 days"),
        ("max-age=15552000", "HTTPS is enforced"),  # exactly 180 days
    ],
)
def test_hsts_says_what_is_wrong(value: str, expected: str) -> None:
    [finding, *_] = check_headers({"Strict-Transport-Security": value})
    assert expected in finding.message


def test_hsts_over_http_fails() -> None:
    findings = check_headers({"Strict-Transport-Security": LONG_ENOUGH}, https=False)
    assert status_of(findings, "Strict-Transport-Security") is Status.FAIL


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("default-src 'self'", Status.PASS),
        ("default-src *; script-src 'self'", Status.PASS),
        ("default-src 'self'; style-src 'unsafe-inline'", Status.PASS),
        ("script-src 'nonce-abc' 'unsafe-inline'", Status.PASS),
        ("script-src 'sha256-abc' 'unsafe-inline'", Status.PASS),
        ("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:", Status.PASS),
        ("", Status.WARN),
        (" ; ", Status.WARN),
        ("upgrade-insecure-requests", Status.WARN),
        ("default-src *", Status.WARN),
        ("script-src https:", Status.WARN),
        ("script-src 'nonce-abc' https:", Status.WARN),
        ("SCRIPT-SRC 'self' 'UNSAFE-EVAL'", Status.WARN),
        # Other ways to write "any site".
        ("script-src https://*", Status.WARN),
        ("script-src *:443", Status.WARN),
        ("script-src https://*.example.com", Status.PASS),
        # An injected script can be put inside a data: URL.
        ("script-src 'self' data:", Status.WARN),
        ("script-src 'nonce-abc' 'strict-dynamic' data:", Status.PASS),
        ("script-src 'self'; img-src data:", Status.PASS),
        # These replace script-src for <script> tags and for attributes like onclick.
        ("script-src 'self'; script-src-elem 'unsafe-inline'", Status.WARN),
        ("script-src 'self'; script-src-elem *", Status.WARN),
        ("script-src 'self'; script-src-attr 'unsafe-inline'", Status.WARN),
        (
            "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'",
            Status.PASS,
        ),
        # A repeated directive is ignored.
        ("script-src *; script-src 'self'", Status.WARN),
        # Two policies: a script must be allowed by both.
        ("upgrade-insecure-requests, default-src 'self'", Status.PASS),
        ("default-src *, script-src 'unsafe-inline'", Status.WARN),
    ],
)
def test_csp_values(value: str, expected: Status) -> None:
    findings = check_headers({"Content-Security-Policy": value})
    assert status_of(findings, "Content-Security-Policy") is expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, "Missing."),
        ({"Content-Security-Policy": ""}, "Present, but empty"),
        ({"Content-Security-Policy-Report-Only": "default-src 'self'"}, "Only sent as"),
        # An empty report-only policy doesn't even report anything.
        ({"Content-Security-Policy-Report-Only": ""}, "Missing."),
        # The policy that blocks something is the one that counts.
        (
            {
                "Content-Security-Policy": "default-src 'self'",
                "Content-Security-Policy-Report-Only": "default-src *",
            },
            "Present.",
        ),
    ],
)
def test_csp_says_what_is_wrong(headers: dict[str, str], expected: str) -> None:
    findings = check_headers(headers)
    message = next(f.message for f in findings if f.check == "Content-Security-Policy")
    assert message.startswith(expected)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("upgrade-insecure-requests", "does not limit which scripts can run"),
        (
            "script-src 'unsafe-inline' 'unsafe-eval'",
            "allows 'unsafe-inline' and allows 'unsafe-eval'",
        ),
        ("script-src * data:", "from any site and allows scripts in data: URLs"),
        # Two policies: only what the strongest one allows is a problem.
        ("script-src * 'unsafe-eval', script-src data:", "but allows scripts in data:"),
    ],
)
def test_csp_weaknesses_are_named(value: str, expected: str) -> None:
    findings = check_headers({"Content-Security-Policy": value})
    message = next(f.message for f in findings if f.check == "Content-Security-Policy")
    assert expected in message


def test_report_only_csp_does_not_protect_against_framing() -> None:
    findings = check_headers(
        {"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"}
    )
    assert status_of(findings, "X-Frame-Options") is Status.WARN


@pytest.mark.parametrize(
    ("csp", "expected"),
    [
        ("frame-ancestors 'none'", Status.PASS),
        ("frame-ancestors", Status.PASS),  # no sources means the same as 'none'
        ("frame-ancestors https://*.example.com", Status.PASS),
        ("frame-ancestors *, frame-ancestors 'self'", Status.PASS),
        ("frame-ancestors *", Status.WARN),
        ("frame-ancestors https:", Status.WARN),
        ("frame-ancestors https://*", Status.WARN),
        ("default-src 'self'; report-uri /frame-ancestors", Status.WARN),
    ],
)
def test_frame_ancestors(csp: str, expected: Status) -> None:
    findings = check_headers({"Content-Security-Policy": csp})
    assert status_of(findings, "X-Frame-Options") is expected


def test_open_frame_ancestors_wins_over_x_frame_options() -> None:
    findings = check_headers(
        {"Content-Security-Policy": "frame-ancestors *", "X-Frame-Options": "DENY"}
    )
    assert status_of(findings, "X-Frame-Options") is Status.WARN


@pytest.mark.parametrize(
    ("value", "expected", "message"),
    [
        ("SAMEORIGIN, SAMEORIGIN", Status.PASS, "Set to SAMEORIGIN."),
        ("DENY, SAMEORIGIN", Status.WARN, "conflicting values: DENY, SAMEORIGIN."),
        ("ALLOW-FROM x", Status.WARN, "unrecognised value: ALLOW-FROM X."),
    ],
)
def test_x_frame_options_values(value: str, expected: Status, message: str) -> None:
    findings = check_headers({"X-Frame-Options": value})
    finding = next(f for f in findings if f.check == "X-Frame-Options")
    assert finding.status is expected
    assert message in finding.message


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("nosniff, nosniff", Status.PASS),
        ("sniff, nosniff", Status.FAIL),
        ("", Status.FAIL),
    ],
)
def test_content_type_options_values(value: str, expected: Status) -> None:
    findings = check_headers({"X-Content-Type-Options": value})
    assert status_of(findings, "X-Content-Type-Options") is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("same-origin", Status.PASS),
        ("no-referrer, strict-origin-when-cross-origin", Status.PASS),
        ("strict-origin, a-future-value", Status.PASS),
        ("no-referrer, unsafe-url", Status.WARN),
        ("banana", Status.WARN),
    ],
)
def test_referrer_policy_values(value: str, expected: Status) -> None:
    findings = check_headers({"Referrer-Policy": value})
    assert status_of(findings, "Referrer-Policy") is expected


@pytest.mark.parametrize("server", ["h2o", "AmazonS3", "Apache", "gws"])
def test_server_name_with_a_digit_is_not_a_version(server: str) -> None:
    findings = check_headers({"Server": server})
    assert not any(f.check == "Server" for f in findings)


@pytest.mark.parametrize(
    "server", ["nginx/1.25", "h2o/2.2.6", "Apache/2", "Jetty(9.4.51)", "Acme 12"]
)
def test_server_versions_are_reported(server: str) -> None:
    findings = check_headers({"Server": server})
    assert status_of(findings, "Server") is Status.WARN


@pytest.mark.parametrize(
    "header", ["Server", "X-Powered-By", "Referrer-Policy", "X-Frame-Options"]
)
def test_long_header_values_are_shortened(header: str) -> None:
    value = "acme/1 " + " " * 500 + "x" * 50_000

    messages = [f.message for f in check_headers({header: value})]

    assert max(len(message) for message in messages) < 300
    assert not any("  " in message for message in messages)
