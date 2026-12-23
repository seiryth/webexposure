"""Check HTTPS: is the certificate trusted and fresh, and does http:// lead to https://?

Like headers.py, these checks are pure. The network code that collects the facts
lives in network.py, so everything here can be tested without internet access.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from webexposure.findings import Finding, Status

CERTIFICATE_EXPIRY_WARNING_DAYS = 14


@dataclass(frozen=True)
class CertificateResult:
    """What we learned about a site's certificate.

    Exactly one field is set: not_after when the certificate is trusted,
    error when it is not (for example "certificate has expired").
    """

    not_after: datetime | None = None
    error: str | None = None


def check_certificate_expiry(not_after: datetime, now: datetime) -> Finding:
    """Check whether a TLS certificate is expired or approaching expiry."""
    name = "TLS Certificate Expiry"

    if not_after.tzinfo is None or now.tzinfo is None:
        raise ValueError("Certificate expiry and current time must be timezone-aware.")

    if not_after <= now:
        return Finding(
            check=name,
            status=Status.FAIL,
            message=(
                f"Expired on {not_after.date()}. "
                "Browsers show visitors a full-page security warning."
            ),
        )

    remaining = not_after - now
    days = remaining.days

    if remaining < timedelta(days=CERTIFICATE_EXPIRY_WARNING_DAYS):
        if days == 0:
            expiry = "less than a day"
        elif days == 1:
            expiry = "1 day"
        else:
            expiry = f"{days} days"

        return Finding(
            check=name,
            status=Status.WARN,
            message=(
                f"Expires in {expiry}. "
                "Renew it soon, or check that automatic renewal is working."
            ),
        )

    return Finding(
        check=name,
        status=Status.PASS,
        message=f"Valid for {days} more days.",
    )


def check_certificate(result: CertificateResult, now: datetime) -> Finding:
    """Check that the certificate is trusted, then how long it stays valid."""
    if result.not_after is None:
        # Python's error messages often end with a period; drop it so we don't print "..".
        reason = (result.error or "no certificate information").rstrip(".")
        return Finding(
            check="TLS Certificate",
            status=Status.FAIL,
            message=(
                f"Not trusted by browsers: {reason}. "
                "Visitors see a full-page security warning."
            ),
        )

    # Checking not_after above also tells mypy it is a datetime from here on.
    return check_certificate_expiry(result.not_after, now)


def check_https_redirect(final_url: str | None) -> Finding:
    """Check where a visitor ends up after typing http://.

    final_url is None when the site does not answer on plain HTTP at all.
    """
    name = "HTTPS Redirect"

    if final_url is None:
        return Finding(
            name,
            Status.PASS,
            "Plain HTTP is not served, so no page can load unencrypted.",
        )
    if final_url.startswith("https://"):
        return Finding(name, Status.PASS, "http:// redirects to https://.")
    return Finding(
        name,
        Status.FAIL,
        "Visitors who type http:// stay on an unencrypted connection. "
        "Passwords and cookies can be read or changed on the way.",
    )


def check_old_tls_versions(
    accepted: dict[str, bool | None], modern_accepted: bool = True
) -> Finding:
    """Check whether the server still accepts retired TLS versions.

    accepted maps a version name such as "TLS 1.0" to True (the server accepted it),
    False (it refused) or None (this machine could not make the attempt).
    modern_accepted is False when the server refuses TLS 1.2 and 1.3 as well.
    """
    name = "Old TLS Versions"

    still_accepted = [version for version, ok in accepted.items() if ok is True]
    if still_accepted and not modern_accepted:
        return Finding(
            name,
            Status.FAIL,
            f"Only accepts {' and '.join(still_accepted)}, which were retired in 2021. "
            "Modern browsers refuse to open the site. Turn on TLS 1.2 and 1.3.",
        )
    if still_accepted:
        return Finding(
            name,
            Status.WARN,
            f"Still accepts {' and '.join(still_accepted)}, which were retired in 2021. "
            "Turn them off in the web server's TLS settings.",
        )

    untested = [version for version, ok in accepted.items() if ok is None]
    if untested:
        return Finding(
            name,
            Status.WARN,
            f"Could not test {' and '.join(untested)}: the TLS library on this "
            "machine refuses to use them. Run webexposure elsewhere to check.",
        )

    return Finding(
        name, Status.PASS, "Retired TLS versions (1.0 and 1.1) are turned off."
    )
