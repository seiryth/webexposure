from datetime import UTC, datetime, timedelta

import pytest

from webexposure.checks.tls import (
    CertificateResult,
    check_certificate,
    check_certificate_expiry,
    check_https_redirect,
    check_old_tls_versions,
)
from webexposure.findings import Status

NOW = datetime(2027, 1, 1, tzinfo=UTC)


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


def test_untrusted_certificate_fails() -> None:
    result = CertificateResult(error="self-signed certificate")

    finding = check_certificate(result, NOW)

    assert finding.check == "TLS Certificate"
    assert finding.status is Status.FAIL
    assert "self-signed certificate" in finding.message


def test_trusted_certificate_is_checked_for_expiry() -> None:
    result = CertificateResult(not_after=NOW + timedelta(days=63))

    finding = check_certificate(result, NOW)

    assert finding.check == "TLS Certificate Expiry"
    assert finding.status is Status.PASS


def test_redirect_to_https_passes() -> None:
    finding = check_https_redirect("https://www.example.com/")
    assert finding.status is Status.PASS


def test_staying_on_http_fails() -> None:
    finding = check_https_redirect("http://example.com")
    assert finding.status is Status.FAIL


def test_no_plain_http_passes() -> None:
    finding = check_https_redirect(None)
    assert finding.status is Status.PASS


def test_old_tls_turned_off_passes() -> None:
    finding = check_old_tls_versions({"TLS 1.0": False, "TLS 1.1": False})
    assert finding.status is Status.PASS


def test_old_tls_accepted_warns() -> None:
    finding = check_old_tls_versions({"TLS 1.0": True, "TLS 1.1": True})

    assert finding.status is Status.WARN
    assert "TLS 1.0 and TLS 1.1" in finding.message


def test_only_accepted_versions_are_named() -> None:
    finding = check_old_tls_versions({"TLS 1.0": False, "TLS 1.1": True})

    assert finding.status is Status.WARN
    assert "Still accepts TLS 1.1," in finding.message


def test_untested_old_tls_warns_and_says_so() -> None:
    finding = check_old_tls_versions({"TLS 1.0": None, "TLS 1.1": False})

    assert finding.status is Status.WARN
    assert "Could not test TLS 1.0" in finding.message


def test_only_old_tls_accepted_fails() -> None:
    finding = check_old_tls_versions(
        {"TLS 1.0": True, "TLS 1.1": True}, modern_accepted=False
    )

    assert finding.status is Status.FAIL
    assert "Only accepts TLS 1.0 and TLS 1.1" in finding.message
