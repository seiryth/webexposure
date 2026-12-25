"""Check the cookies a website sets.

Like headers.py, this check is pure: it only looks at Set-Cookie headers that have
already been fetched. Cookie values can be secret, so they never end up in a message.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from webexposure.findings import Finding, Status, quote

# Names that web frameworks use for cookies that keep a visitor logged in, such as
# PHPSESSID, connect.sid, access_token and wordpress_logged_in_... The last line is
# for ASP.NET, WordPress admin pages and Drupal. This is a guess: nothing in a
# cookie says what it is for.
LOGIN_NAME = re.compile(
    r"session|sess[._-]?id|(^|[._-])sid($|[._-])|auth(?!or)|login|logged[._-]?in"
    r"|remember|jwt|identity|(^|(access|refresh|id|user)[._-]?)token$"
    r"|aspnet(core)?\.(application)?cookie|wordpress_sec_|^s?sess[0-9a-f]{32}$"
)

# These protect forms (CSRF). Scripts on the page often have to read them.
FORM_PROTECTION_NAME = re.compile(r"csrf|xsrf|antiforgery")

MAX_NAMES_SHOWN = 5


@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: dict[str, str]  # e.g. {"secure": "", "samesite": "lax"}

    @property
    def is_login(self) -> bool:
        name = self.name.lower()
        return bool(LOGIN_NAME.search(name)) and not FORM_PROTECTION_NAME.search(name)


def check_cookies(set_cookie_headers: Iterable[str], now: datetime) -> list[Finding]:
    """Return findings for the cookies in a list of Set-Cookie headers."""
    # Like a browser, let a cookie replace an earlier one with the same name and scope.
    latest = {}
    for header in set_cookie_headers:
        cookie = _parse(header)
        if cookie is None:
            continue
        scope = (cookie.attributes.get("domain"), cookie.attributes.get("path"))
        latest[cookie.name, scope] = cookie
    cookies = [c for c in latest.values() if not _is_deleted(c, now)]

    if not cookies:
        return [Finding("Cookies", Status.PASS, "No cookies are set on this page.")]
    return [
        _check_secure(cookies),
        _check_http_only(cookies),
        _check_same_site(cookies),
    ]


def _parse(header: str) -> Cookie | None:
    pair, *parts = header.split(";")
    if pair.strip() in ("", "="):
        return None  # no name and no value: browsers ignore it
    name, equals, _ = pair.partition("=")
    attributes = {}
    for part in parts:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip().lower()
    # Browsers accept a cookie without "=" and treat all of it as the value.
    return Cookie(name.strip() if equals else "", attributes)


def _is_deleted(cookie: Cookie, now: datetime) -> bool:
    """Sites remove a cookie by setting it again with an expiry in the past."""
    max_age = cookie.attributes.get("max-age", "")
    if re.fullmatch(r"-?[0-9]+", max_age):  # browsers prefer this over Expires
        return max_age.startswith("-") or not max_age.strip("0")
    try:
        expires = parsedate_to_datetime(cookie.attributes.get("expires", ""))
    except ValueError:
        return False  # no usable date: kept until the browser is closed
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    return expires <= now


def _names(cookies: Sequence[Cookie]) -> str:
    """List cookie names for a message, without letting a site flood the report."""
    names = list(dict.fromkeys(quote(c.name, 40) or "(no name)" for c in cookies))
    shown = ", ".join(names[:MAX_NAMES_SHOWN])
    if len(names) > MAX_NAMES_SHOWN:
        shown += f" and {len(names) - MAX_NAMES_SHOWN} more"
    return shown


def _check_secure(cookies: list[Cookie]) -> Finding:
    name = "Cookie Secure"
    missing = [c for c in cookies if "secure" not in c.attributes]
    login = [c for c in missing if c.is_login]
    if login:
        return Finding(
            name,
            Status.FAIL,
            f"Missing on cookies that look like a login: {_names(login)}. "
            "They can be sent over http://, where others can read them.",
        )
    if missing:
        return Finding(
            name,
            Status.WARN,
            f"Missing on: {_names(missing)}. "
            "These cookies can be sent over http://, where others can read them.",
        )
    return Finding(name, Status.PASS, "All cookies are only sent over HTTPS.")


def _check_http_only(cookies: list[Cookie]) -> Finding:
    name = "Cookie HttpOnly"
    # Scripts may need other cookies, such as a language choice, so only
    # cookies that look like a login are expected to have it.
    missing = [c for c in cookies if c.is_login and "httponly" not in c.attributes]
    if missing:
        return Finding(
            name,
            Status.FAIL,
            f"Missing on cookies that look like a login: {_names(missing)}. "
            "An injected script (XSS) can steal them.",
        )
    return Finding(name, Status.PASS, "No login cookies that scripts can read.")


def _check_same_site(cookies: list[Cookie]) -> Finding:
    name = "Cookie SameSite"
    rejected = [
        c
        for c in cookies
        if c.attributes.get("samesite") == "none" and "secure" not in c.attributes
    ]
    if rejected:
        return Finding(
            name,
            Status.WARN,
            f"Set to None without Secure on: {_names(rejected)}. "
            "Browsers can refuse these cookies.",
        )

    open_login = [
        c
        for c in cookies
        if c.is_login and c.attributes.get("samesite") not in ("lax", "strict")
    ]
    if open_login:
        return Finding(
            name,
            Status.WARN,
            f"Not Lax or Strict on cookies that look like a login: {_names(open_login)}. "
            "Other sites may be able to act as a logged-in visitor (CSRF).",
        )
    return Finding(name, Status.PASS, "No login cookies that other sites can use.")
