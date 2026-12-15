"""Check the HTTP security headers a website sends.

This check is pure: it only looks at headers that have already been fetched,
so it can be tested without any network access.
"""

import re
from collections.abc import Mapping

from webexposure.findings import Finding, Status

# Browsers should remember "HTTPS only" for at least 180 days.
HSTS_MIN_MAX_AGE = 180 * 24 * 60 * 60


def check_headers(headers: Mapping[str, str]) -> list[Finding]:
    """Return findings for the security headers in an HTTP response."""
    # Header names are case-insensitive, so normalise them once.
    h = {name.lower(): value for name, value in headers.items()}

    return [
        _check_hsts(h),
        _check_csp(h),
        _check_frame_options(h),
        _check_content_type_options(h),
        _check_referrer_policy(h),
        *_check_information_leaks(h),
    ]


def _check_hsts(h: dict[str, str]) -> Finding:
    name = "Strict-Transport-Security"
    value = h.get("strict-transport-security")
    if value is None:
        return Finding(
            name,
            Status.FAIL,
            "Missing. Browsers are not told to always use HTTPS for this site.",
        )

    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    if not match:
        return Finding(name, Status.FAIL, "Present but has no valid max-age value.")

    max_age = int(match.group(1))
    if max_age < HSTS_MIN_MAX_AGE:
        days = max_age // 86400
        return Finding(
            name,
            Status.WARN,
            f"max-age is only {days} days. At least 180 days is recommended.",
        )
    return Finding(name, Status.PASS, "HTTPS is enforced by the browser.")


def _check_csp(h: dict[str, str]) -> Finding:
    name = "Content-Security-Policy"
    value = h.get("content-security-policy")
    if value is None:
        return Finding(
            name,
            Status.WARN,
            "Missing. A CSP limits the damage if an attacker injects scripts (XSS).",
        )

    weak = [kw for kw in ("'unsafe-inline'", "'unsafe-eval'") if kw in value.lower()]
    if weak:
        return Finding(
            name,
            Status.WARN,
            f"Present, but allows {', '.join(weak)}, which weakens XSS protection.",
        )
    return Finding(name, Status.PASS, "Present.")


def _check_frame_options(h: dict[str, str]) -> Finding:
    name = "X-Frame-Options"
    csp = h.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        return Finding(
            name,
            Status.PASS,
            "Framing is controlled by the CSP frame-ancestors directive.",
        )

    value = h.get("x-frame-options", "").strip().upper()
    if value in ("DENY", "SAMEORIGIN"):
        return Finding(name, Status.PASS, f"Set to {value}.")
    if value:
        return Finding(name, Status.WARN, f"Has an unrecognised value: {value}.")
    return Finding(
        name,
        Status.WARN,
        "Missing. Other sites can embed this page in a frame (clickjacking).",
    )


def _check_content_type_options(h: dict[str, str]) -> Finding:
    name = "X-Content-Type-Options"
    value = h.get("x-content-type-options", "").strip().lower()
    if value == "nosniff":
        return Finding(name, Status.PASS, "Set to nosniff.")
    return Finding(
        name,
        Status.FAIL,
        "Missing or wrong. Should be 'nosniff' so browsers don't guess file types.",
    )


def _check_referrer_policy(h: dict[str, str]) -> Finding:
    name = "Referrer-Policy"
    value = h.get("referrer-policy", "").strip().lower()
    if not value:
        return Finding(
            name,
            Status.WARN,
            "Missing. Full URLs may be sent to other sites when visitors click links.",
        )
    if value in ("unsafe-url", "no-referrer-when-downgrade"):
        return Finding(
            name, Status.WARN, f"Set to '{value}', which shares more than needed."
        )
    return Finding(name, Status.PASS, f"Set to '{value}'.")


def _check_information_leaks(h: dict[str, str]) -> list[Finding]:
    findings = []

    server = h.get("server", "")
    if re.search(r"\d", server):
        findings.append(
            Finding(
                "Server",
                Status.WARN,
                f"Reveals software version: '{server}'. "
                "Attackers use this to look up known vulnerabilities.",
            )
        )

    powered_by = h.get("x-powered-by")
    if powered_by:
        findings.append(
            Finding(
                "X-Powered-By",
                Status.WARN,
                f"Reveals technology used: '{powered_by}'. Consider removing it.",
            )
        )

    return findings
