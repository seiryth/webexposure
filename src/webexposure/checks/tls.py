"""TLS certificate checks."""

from datetime import datetime, timedelta

from webexposure.findings import Finding, Status

CERTIFICATE_EXPIRY_WARNING_DAYS = 14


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
