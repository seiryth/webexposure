"""Feed random input to the code that reads text from websites and users.

The other tests check inputs somebody thought of. These use Hypothesis to try
hundreds of strange ones on every run, and only check rules that must always hold,
such as "never crash" and "never print a control character".
"""

from datetime import UTC, datetime
from unittest.mock import patch

import httpx
from hypothesis import given, settings
from hypothesis import strategies as st

from webexposure import network, ownership
from webexposure.checks.cookies import check_cookies
from webexposure.checks.headers import check_headers
from webexposure.checks.mail import (
    MailRecords,
    check_dmarc,
    check_spf,
    is_dmarc,
    is_spf,
)
from webexposure.findings import Finding
from webexposure.report import safe_text
from webexposure.target import parse_target

NOW = datetime(2027, 1, 1, tzinfo=UTC)

# No time limit per input: a slow CI machine must not fail the test.
settings.register_profile("webexposure", max_examples=500, deadline=None)
settings.load_profile("webexposure")


def text_with(*pieces: str) -> st.SearchStrategy[str]:
    """Completely random text, or a random mix of pieces that mean something.

    Random text alone almost never contains something like "max-age=", so it
    would not get far into the code.
    """
    mixed = st.lists(st.sampled_from(pieces), max_size=15).map("".join)
    return st.text(max_size=200) | mixed


# Each header has its own pieces, so that useful combinations come up often.
HEADERS = st.fixed_dictionaries(
    {},
    optional={
        "Strict-Transport-Security": text_with(
            *("max-age=", "max-age=0;", f"max-age={'9' * 5000};", "1"),
            *('"', ";", ",", " "),
        ),
        "Content-Security-Policy": text_with(
            *("default-src ", "script-src ", "frame-ancestors ", "https: ", "* ", ";"),
            *("'unsafe-inline' ", "'nonce-a' ", "'strict-dynamic' ", ",", "DATA: "),
            *("script-src-elem ", "script-src-attr ", "https://* "),
        ),
        "Content-Security-Policy-Report-Only": text_with("default-src ", ";", ",", " "),
        "X-Frame-Options": text_with("deny", "SAMEORIGIN", "x" * 5000, ",", " "),
        "X-Content-Type-Options": text_with("nosniff", "x", ",", " "),
        "Referrer-Policy": text_with(
            *("no-referrer", "unsafe-url", "x" * 5000, ",", " ")
        ),
        "Server": text_with("nginx", "/1.2", "\x1b[2J", "\r\n", " " * 500, "9" * 5000),
        "X-Powered-By": text_with(
            "PHP", "/8", "\x1b[2J", "\r\n", " " * 500, "9" * 5000
        ),
    },
)
COOKIES = text_with(
    *(" ", ",", ";", "=", "-1", "0", "9" * 5000, "\x1b[2J", "a", "sid", "token"),
    *("Secure", "HttpOnly", "SameSite=", "None", "Lax", "Path=/", "Domain="),
    *("Max-Age=", "Expires=", "Thu, 01 Jan 1970 00:00:00 GMT"),
    *("Fri, 31 Dec 9999 23:59:59 -2359", "Mon, 01 Jan 0001 00:00:00 +2359"),
)
SPF = text_with(
    *("v=spf1 ", " ", "+", "-", "~", "?", "all", "all ", "redirect=", "include:"),
    *(
        "example.com",
        "other.example",
        "ip4:",
        "0.0.0.0",
        "/0 ",
        "a",
        "mx",
        "x" * 5000,
        "%{d}",
        "\x1b[2J",
        "\u201c",
    ),
)
DMARC = text_with(
    *("v=DMARC1;", "p=", "sp=", "t=y", "none", "reject", "quarantine", ";", "="),
    *("rua=mailto:a@b.c", "x" * 5000, "\x1b[2J", " "),
)
DOMAINS = st.sampled_from(["example.com", "other.example"])
ADDRESSES = text_with(
    *("http://", "https://", "ftp://", "a", ".", "..", ":", "99999", "-", "%", " "),
    *("[", "]", "::1", "@", "/", "?", "#", "\\", "xn--", "ß", "\u3002", "\u200d"),
)


def assert_safe_to_print(findings: list[Finding]) -> None:
    assert findings
    for finding in findings:
        assert safe_text(finding.message).isprintable()
        # Long enough for every message, so only a flood of site text can break it.
        assert len(finding.message) < 500


@given(HEADERS, st.booleans())
def test_headers(headers: dict[str, str], https: bool) -> None:
    assert_safe_to_print(check_headers(headers, https))


@given(st.lists(COOKIES, max_size=8))
def test_cookies(set_cookie_headers: list[str]) -> None:
    assert_safe_to_print(check_cookies(set_cookie_headers, NOW))


@given(st.sampled_from(["sid=SECRET", "lang=SECRET", "SECRET"]), COOKIES)
def test_cookie_values_are_never_shown(cookie: str, attributes: str) -> None:
    findings = check_cookies([f"{cookie}; {attributes}"], NOW)

    assert not any("SECRET" in finding.message for finding in findings)


@given(st.dictionaries(DOMAINS, st.lists(SPF, max_size=2)))
def test_spf(dns: dict[str, list[str]]) -> None:
    with patch.object(network, "_text_records", lambda name: dns.get(name, [])):
        found = network.fetch_spf("example.com")
    assert_safe_to_print([check_spf("example.com", found)])


@given(SPF)
def test_is_spf(text: str) -> None:
    is_spf(text)


@given(DOMAINS, st.lists(DMARC, max_size=3))
def test_dmarc(domain: str, records: list[str]) -> None:
    assert_safe_to_print([check_dmarc("example.com", MailRecords(domain, records))])
    for record in records:
        is_dmarc(record)


@given(ADDRESSES)
def test_addresses(target: str) -> None:
    try:
        url = parse_target(target)
    except ValueError:
        return  # a clear error message is a fine answer

    # Everything the network code does with a valid address must work.
    host = url.raw_host.decode("ascii")
    assert host
    host.encode("idna")  # Python does this when it opens a connection
    assert url.scheme in ("http", "https")
    assert url.port is None or 1 <= url.port <= 65535
    httpx.Request("GET", url)
    httpx.URL(scheme="http", host=host, port=80)


KEY = bytes(32)
RECORDS = text_with(
    *("token=", '"', " ", "=", ownership.token_for(KEY, "example.com"), "\x1b[2J", "ß")
)


@given(st.lists(RECORDS, max_size=3), st.lists(RECORDS, max_size=3))
def test_ownership_records(right: list[str], wrong: list[str]) -> None:
    found = {"_webexposure-challenge.example.com": right, "example.com": wrong}

    proof = ownership.find_proof("example.com", KEY, found)
    if proof is None:
        ownership.find_mistake("example.com", "example.com", KEY, found)
    else:
        token = ownership.token_for(KEY, "example.com")
        assert any(token in text.lower() for text in right)
