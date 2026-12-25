"""Check the HTTP security headers a website sends.

This check is pure: it only looks at headers that have already been fetched,
so it can be tested without any network access.
"""

import re
from collections.abc import Mapping

from webexposure.findings import Finding, Status, quote

# Browsers should remember "HTTPS only" for at least 180 days.
HSTS_MIN_MAX_AGE = 180 * 24 * 60 * 60

# Every value a browser understands. Anything else is ignored.
REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}

# CSP sources that match every website: "https:", "*", "https://*", "*:443" and so on.
CSP_ANY_SITE = re.compile(r"https?:|(https?://)?\*(:([0-9]+|\*))?/?")

# A version is a number after a separator ("nginx/1.25", "Jetty(9") or with a dot
# in it ("9.4"). A digit alone can be part of the name, as in "h2o" or "AmazonS3".
VERSION_NUMBER = re.compile(r"[/\s(]v?[0-9]|[0-9]\.[0-9]", re.IGNORECASE)

# One Content-Security-Policy: directive name -> its sources, all in lower case.
Policy = dict[str, list[str]]


def check_headers(headers: Mapping[str, str], https: bool = True) -> list[Finding]:
    """Return findings for the security headers in an HTTP response.

    https says whether the response came over https://. When a site sends the same
    header twice, the values are expected in one string, separated by commas.
    """
    # Header names are case-insensitive, so normalise them once.
    h = {name.lower(): value for name, value in headers.items()}

    return [
        _check_hsts(h, https),
        _check_csp(h),
        _check_frame_options(h),
        _check_content_type_options(h),
        _check_referrer_policy(h),
        *_check_information_leaks(h),
    ]


def _split(value: str, separator: str = ",") -> list[str]:
    """Split a header value into its parts, in lower case and without empty parts."""
    parts = (part.strip().lower() for part in value.split(separator))
    return [part for part in parts if part]


def _check_hsts(h: dict[str, str], https: bool) -> Finding:
    name = "Strict-Transport-Security"
    value = h.get("strict-transport-security")
    if value is None:
        return Finding(
            name,
            Status.FAIL,
            "Missing. Browsers are not told to always use HTTPS for this site.",
        )
    if not https:
        return Finding(
            name,
            Status.FAIL,
            "Sent over http://, where browsers ignore it. Send it over https://.",
        )

    max_age = _hsts_max_age(value)
    if max_age is None:
        return Finding(name, Status.FAIL, "Present but has no valid max-age value.")
    if max_age == 0:
        return Finding(
            name,
            Status.FAIL,
            "max-age is 0, which tells browsers to stop enforcing HTTPS.",
        )
    if max_age < HSTS_MIN_MAX_AGE:
        days = max_age // 86400
        return Finding(
            name,
            Status.WARN,
            f"max-age is only {days} days. At least 180 days is recommended.",
        )
    return Finding(name, Status.PASS, "HTTPS is enforced by the browser.")


def _hsts_max_age(value: str) -> int | None:
    """Return max-age in seconds, or None when there is no valid one."""
    # Browsers only use the first header if there are several.
    first_header = value.split(",")[0]
    for directive in _split(first_header, ";"):
        match = re.fullmatch(r'max-age\s*=\s*"?([0-9]+)"?', directive)
        if match:
            # Python refuses to convert numbers with thousands of digits. The first
            # 12 are enough to know that it is far more than 180 days.
            return int(match.group(1).lstrip("0")[:12] or "0")
    return None


def _parse_csp(h: dict[str, str]) -> list[Policy]:
    """Split the Content-Security-Policy into policies, usually just one."""
    policies = []
    for text in _split(h.get("content-security-policy", "")):
        policy: Policy = {}
        for directive in _split(text, ";"):
            name, *sources = directive.split()
            policy.setdefault(name, sources)  # browsers ignore a repeated directive
        policies.append(policy)
    return policies


def _allows_any_site(sources: list[str]) -> bool:
    return any(CSP_ANY_SITE.fullmatch(source) for source in sources)


def _allows_inline(sources: list[str]) -> bool:
    # Browsers ignore 'unsafe-inline' next to one of these. Sites include it
    # only for very old browsers.
    ignored = any(
        source.startswith(
            ("'strict-dynamic'", "'nonce-", "'sha256-", "'sha384-", "'sha512-")
        )
        for source in sources
    )
    return "'unsafe-inline'" in sources and not ignored


def _csp_weaknesses(policy: Policy) -> list[str]:
    """Say what lets an injected script run despite this policy."""
    # script-src decides which scripts may run; default-src is used without it.
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return ["does not limit which scripts can run"]
    # These two replace it for <script> tags and for attributes such as onclick.
    tags = policy.get("script-src-elem", sources)
    attributes = policy.get("script-src-attr", sources)

    weaknesses = []
    if _allows_inline(tags) or _allows_inline(attributes):
        weaknesses.append("allows 'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        weaknesses.append("allows 'unsafe-eval'")
    # 'strict-dynamic' makes browsers ignore the list of allowed sites.
    if "'strict-dynamic'" not in tags:
        if _allows_any_site(tags):
            weaknesses.append("allows scripts from any site")
        if "data:" in tags:
            weaknesses.append("allows scripts in data: URLs")
    return weaknesses


def _check_csp(h: dict[str, str]) -> Finding:
    name = "Content-Security-Policy"
    policies = _parse_csp(h)
    if not policies:
        if _split(h.get("content-security-policy-report-only", "")):
            return Finding(
                name,
                Status.WARN,
                "Only sent as Content-Security-Policy-Report-Only, which reports "
                "problems but blocks nothing.",
            )
        if "content-security-policy" in h:
            return Finding(name, Status.WARN, "Present, but empty, so it does nothing.")
        return Finding(
            name,
            Status.WARN,
            "Missing. A CSP limits the damage if an attacker injects scripts (XSS).",
        )

    # A script must be allowed by every policy, so the strongest one counts.
    weaknesses = min((_csp_weaknesses(policy) for policy in policies), key=len)
    if weaknesses:
        return Finding(
            name,
            Status.WARN,
            f"Present, but {' and '.join(weaknesses)}, which weakens XSS protection.",
        )
    return Finding(name, Status.PASS, "Present.")


def _check_frame_options(h: dict[str, str]) -> Finding:
    name = "X-Frame-Options"

    # Browsers ignore X-Frame-Options when the CSP has frame-ancestors.
    ancestors = [
        policy["frame-ancestors"]
        for policy in _parse_csp(h)
        if "frame-ancestors" in policy
    ]
    if ancestors:
        if all(_allows_any_site(sources) for sources in ancestors):
            return Finding(
                name,
                Status.WARN,
                "The CSP frame-ancestors directive lets every site embed this page "
                "in a frame (clickjacking).",
            )
        return Finding(
            name,
            Status.PASS,
            "Framing is controlled by the CSP frame-ancestors directive.",
        )

    # Sending the same value twice is harmless, so remove duplicates.
    values = sorted(set(_split(h.get("x-frame-options", ""))))
    if not values:
        return Finding(
            name,
            Status.WARN,
            "Missing. Other sites can embed this page in a frame (clickjacking).",
        )
    shown = quote(", ".join(values).upper())
    if values in (["deny"], ["sameorigin"]):
        return Finding(name, Status.PASS, f"Set to {shown}.")
    if len(values) > 1:
        return Finding(name, Status.WARN, f"Has conflicting values: {shown}.")
    return Finding(name, Status.WARN, f"Has an unrecognised value: {shown}.")


def _check_content_type_options(h: dict[str, str]) -> Finding:
    name = "X-Content-Type-Options"
    # Browsers only look at the first value.
    if _split(h.get("x-content-type-options", ""))[:1] == ["nosniff"]:
        return Finding(name, Status.PASS, "Set to nosniff.")
    return Finding(
        name,
        Status.FAIL,
        "Missing or wrong. Should be 'nosniff' so browsers don't guess file types.",
    )


def _check_referrer_policy(h: dict[str, str]) -> Finding:
    name = "Referrer-Policy"
    values = _split(h.get("referrer-policy", ""))
    if not values:
        return Finding(
            name,
            Status.WARN,
            "Missing. Full URLs may be sent to other sites when visitors click links.",
        )

    # A site can list fallbacks for old browsers. The last value a browser knows wins.
    known = [value for value in values if value in REFERRER_POLICIES]
    if not known:
        return Finding(
            name,
            Status.WARN,
            f"Has an unrecognised value: '{quote(', '.join(values))}'. "
            "Browsers ignore it.",
        )
    policy = known[-1]
    if policy in ("unsafe-url", "no-referrer-when-downgrade"):
        return Finding(
            name, Status.WARN, f"Set to '{policy}', which shares more than needed."
        )
    return Finding(name, Status.PASS, f"Set to '{policy}'.")


def _check_information_leaks(h: dict[str, str]) -> list[Finding]:
    findings = []

    server = h.get("server", "")
    if VERSION_NUMBER.search(server):
        findings.append(
            Finding(
                "Server",
                Status.WARN,
                f"Reveals software version: '{quote(server)}'. "
                "Attackers use this to look up known vulnerabilities.",
            )
        )

    powered_by = h.get("x-powered-by")
    if powered_by:
        findings.append(
            Finding(
                "X-Powered-By",
                Status.WARN,
                f"Reveals technology used: '{quote(powered_by)}'. Consider removing it.",
            )
        )

    return findings
