from datetime import UTC, datetime, timedelta

from webexposure.checks.tls import check_certificate_expiry
from webexposure.findings import Status


def test_expired_certificate_fails() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now - timedelta(days=1)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status == Status.FAIL
    assert finding.message == "Certificate has expired."


def test_certificate_expiring_within_14_days_warns() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=13)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status == Status.WARN


def test_valid_certificate_passes() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=63)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status == Status.PASS
    assert finding.message == "Valid for 63 more days."


def test_exactly_14_days_remaining_passes() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=14)

    finding = check_certificate_expiry(not_after, now)

    assert finding.status == Status.PASS
    assert finding.message == "Valid for 14 more days."
