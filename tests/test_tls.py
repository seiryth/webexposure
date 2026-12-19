from datetime import UTC, datetime, timedelta

import pytest

from webexposure.checks.tls import check_certificate_expiry
from webexposure.findings import Status


def test_expired_certificate_fails() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now - timedelta(days=1)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.FAIL
    assert finding.message == (
        "Expired on 2026-12-31. Browsers show visitors a full-page security warning."
    )


def test_certificate_expiring_within_14_days_warns() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=5)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.WARN
    assert finding.message == (
        "Expires in 5 days. Renew it soon, or check that automatic renewal is working."
    )


def test_certificate_expiring_in_less_than_a_day_warns() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(hours=20)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.WARN
    assert "Expires in less than a day." in finding.message


def test_certificate_expiring_in_one_day_warns() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=1)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.WARN
    assert "Expires in 1 day." in finding.message


def test_valid_certificate_passes() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=63)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.PASS
    assert finding.message == "Valid for 63 more days."


def test_exactly_14_days_remaining_passes() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=14)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status is Status.PASS
    assert finding.message == "Valid for 14 more days."


def test_naive_datetime_raises_value_error() -> None:
    now = datetime(2027, 1, 1)

    with pytest.raises(ValueError, match="timezone-aware"):
        check_certificate_expiry(now + timedelta(days=30), now)
