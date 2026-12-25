from datetime import UTC, datetime

import pytest

from webexposure.checks.cookies import check_cookies
from webexposure.findings import Finding, Status

NOW = datetime(2027, 1, 1, tzinfo=UTC)


def check(*headers: str) -> dict[str, Finding]:
    return {f.check: f for f in check_cookies(headers, NOW)}


def test_no_cookies_passes() -> None:
    findings = check()

    assert list(findings) == ["Cookies"]
    assert findings["Cookies"].status is Status.PASS


@pytest.mark.parametrize("header", ["", " ", "=", ";;;", "; Secure"])
def test_cookie_without_name_and_value_is_ignored(header: str) -> None:
    assert list(check(header)) == ["Cookies"]


def test_well_protected_login_cookie_passes_everything() -> None:
    findings = check("sessionid=abc; Path=/; SECURE; httponly; SameSite=Lax")

    assert len(findings) == 3
    assert all(f.status is Status.PASS for f in findings.values())


def test_unprotected_login_cookie() -> None:
    findings = check("PHPSESSID=abc; path=/")

    assert findings["Cookie Secure"].status is Status.FAIL
    assert findings["Cookie HttpOnly"].status is Status.FAIL
    assert findings["Cookie SameSite"].status is Status.WARN


def test_other_cookies_only_need_secure() -> None:
    findings = check("lang=en")

    assert findings["Cookie Secure"].status is Status.WARN
    assert findings["Cookie HttpOnly"].status is Status.PASS
    assert findings["Cookie SameSite"].status is Status.PASS


@pytest.mark.parametrize(
    "name",
    [
        "PHPSESSID",
        "JSESSIONID",
        "ASP.NET_SessionId",
        "connect.sid",
        "SID",
        "laravel_session",
        "_myapp_session",
        ".AspNetCore.Identity.Application",
        ".ASPXAUTH",
        ".AspNetCore.Cookies",
        ".AspNet.ApplicationCookie",
        "wordpress_sec_1a2b",
        "SSESS0123456789abcdef0123456789abcdef",
        "wordpress_logged_in_1a2b",
        "remember_web_1a2b",
        "access_token",
        "token",
        "__Host-session",
    ],
)
def test_login_cookies_are_recognised(name: str) -> None:
    assert check(f"{name}=abc; Secure")["Cookie HttpOnly"].status is Status.FAIL


@pytest.mark.parametrize(
    "name",
    [
        "lang",
        "_ga",
        "csrftoken",
        "XSRF-TOKEN",
        "csrf_session",
        "author",
        "sidebar",
        ".AspNetCore.Culture",
    ],
)
def test_other_cookies_are_not_mistaken_for_a_login(name: str) -> None:
    assert check(f"{name}=abc; Secure")["Cookie HttpOnly"].status is Status.PASS


def test_the_value_does_not_decide_what_a_cookie_is() -> None:
    assert check("a=session; Secure")["Cookie HttpOnly"].status is Status.PASS
    # Without "=" all of it is the value, so it must not be shown either.
    message = check("my-secret-session")["Cookie Secure"].message
    assert "secret" not in message
    assert "(no name)" in message


@pytest.mark.parametrize(
    ("attributes", "expected"),
    [
        ("Secure; SameSite=Strict", Status.PASS),
        ("Secure; SameSite=None", Status.WARN),
        ("Secure; SameSite=banana", Status.WARN),
        ("Secure", Status.WARN),
        # Browsers use the last one.
        ("Secure; SameSite=None; SameSite=Lax", Status.PASS),
    ],
)
def test_same_site_on_a_login_cookie(attributes: str, expected: Status) -> None:
    findings = check(f"sid=abc; HttpOnly; {attributes}")
    assert findings["Cookie SameSite"].status is expected


def test_same_site_none_needs_secure_on_every_cookie() -> None:
    assert check("ad=1; SameSite=None")["Cookie SameSite"].status is Status.WARN
    assert check("ad=1; SameSite=None; Secure")["Cookie SameSite"].status is Status.PASS


@pytest.mark.parametrize(
    "expiry",
    [
        "Max-Age=0",
        "Max-Age=-1",
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "Expires=Thu, 01-Jan-1970 00:00:00 GMT",
        "Expires=Thu, 01 Jan 1970 00:00:00",
        "Max-Age=0; Expires=Fri, 01 Jan 2038 00:00:00 GMT",
    ],
)
def test_deleted_cookies_are_ignored(expiry: str) -> None:
    assert list(check(f"sessionid=; {expiry}")) == ["Cookies"]


@pytest.mark.parametrize(
    "expiry",
    [
        "Max-Age=3600",
        "Max-Age=" + "9" * 5000,
        "Expires=Fri, 01 Jan 2038 00:00:00 GMT",
        "Expires=banana",
        "Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ],
)
def test_other_expiry_values_keep_the_cookie(expiry: str) -> None:
    assert "Cookie Secure" in check(f"sessionid=abc; {expiry}")


def test_a_later_cookie_replaces_an_earlier_one() -> None:
    good = "sid=2; Path=/; Secure; HttpOnly; SameSite=Lax"

    assert check("sid=1; Path=/", good)["Cookie Secure"].status is Status.PASS
    # Another path makes it another cookie, so both count.
    assert check("sid=1; Path=/app", good)["Cookie Secure"].status is Status.FAIL


def test_many_and_long_names_are_shortened() -> None:
    message = check(*(f"{i}{'x' * 5000}=1" for i in range(50)))["Cookie Secure"].message

    assert "and 45 more" in message
    assert len(message) < 400
