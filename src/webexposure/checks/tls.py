"""TLS certificate checks."""

from datetime import datetime, timedelta

from webexposure.findings import Finding, Status

CERTIFICATE_EXPIRY_WARNING_DAYS = 14


def check_certificate_expiry(not_after: datetime, now: datetime) -> Finding:
    """Check whether a TLS certificate is expired or approaching expiry."""
    if not_after.tzinfo is None or now.tzinfo is None:
        raise ValueError("Certificate expiry and current time must be timezone-aware.")

    if not_after <= now:
        return Finding(
            check="TLS Certificate Expiry",
            status=Status.FAIL,
            message="Certificate has expired.",
        )

    remaining = not_after - now

    if remaining < timedelta(days=CERTIFICATE_EXPIRY_WARNING_DAYS):
        days = remaining.days
        return Finding(
            check="TLS Certificate Expiry",
            status=Status.WARN,
            message=f"Certificate expires in {days} days.",
        )

    days = remaining.days
    return Finding(
        check="TLS Certificate Expiry",
        status=Status.PASS,
        message=f"Valid for {days} more days.",
    )
