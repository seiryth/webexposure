import pytest

from webexposure.checks.mail import (
    MailRecords,
    check_dmarc,
    check_spf,
    is_dmarc,
    is_spf,
    spf_redirect,
)
from webexposure.findings import Status


def spf(*records: str, domain: str = "example.com") -> Status:
    return check_spf("example.com", MailRecords(domain, list(records))).status


def dmarc(*records: str, domain: str = "example.com") -> Status:
    return check_dmarc("example.com", MailRecords(domain, list(records))).status


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 include:_spf.example.net ~all", Status.PASS),
        ("v=spf1 a mx/24 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all", Status.PASS),
        ("v=spf1 a:mail.example.com ptr exists:%{i}.example.com -all", Status.PASS),
        ("V=SPF1 -ALL", Status.PASS),
        ("v=spf1 -all exp=why.example.com", Status.PASS),
        # Receivers stop at "all", so what comes after it doesn't count.
        ("v=spf1 -all +all", Status.PASS),
        ("v=spf1", Status.WARN),
        ("v=spf1 mx", Status.WARN),
        ("v=spf1 mx ?all", Status.WARN),
        ("v=spf1 redirect=%{d}.example.net", Status.WARN),
        ("v=spf1 +all", Status.FAIL),
        ("v=spf1 mx all", Status.FAIL),
        ("v=spf1 ip4:0.0.0.0/0 -all", Status.FAIL),
        # Mistakes that make receivers reject the whole record.
        ("v=spf1 include _spf.example.net -all", Status.FAIL),
        ("v=spf1 mx -al", Status.FAIL),
        ("v=spf1 192.0.2.1 -all", Status.FAIL),
    ],
)
def test_spf_records(record: str, expected: Status) -> None:
    assert spf(record) is expected


def test_missing_and_double_spf() -> None:
    assert spf() is Status.WARN
    assert spf("v=spf1 -all", "v=spf1 mx -all") is Status.FAIL


def test_spf_redirect_to_a_domain_without_spf() -> None:
    finding = check_spf("example.com", MailRecords("gone.example", []))

    assert finding.status is Status.FAIL
    assert "gone.example" in finding.message


@pytest.mark.parametrize(
    "records",
    [["v=spf1 -all", "v=spf1 -all"], ["v=spf1 mx -al"], ["v=spf1 mx"]],
)
def test_spf_names_the_domain_with_the_broken_record(records: list[str]) -> None:
    finding = check_spf("example.com", MailRecords("other.example", records))

    assert "other.example (used by example.com)" in finding.message


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 redirect=_spf.example.net", "_spf.example.net"),
        ("v=spf1 mx REDIRECT=_spf.example.net", "_spf.example.net"),
        ("v=spf1 redirect=_spf.example.net -all", None),
        ("v=spf1 -all", None),
    ],
)
def test_spf_redirect(record: str, expected: str | None) -> None:
    assert spf_redirect(record) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=reject", Status.PASS),
        ("v=DMARC1;p=quarantine;rua=mailto:dmarc@example.com;", Status.PASS),
        ("v=DMARC1; P=Reject; sp=quarantine", Status.PASS),
        ("v=DMARC1; p=none", Status.WARN),
        ("v=DMARC1; p=rejct", Status.WARN),
        ("v=DMARC1", Status.WARN),
        ("v=DMARC1; p=reject; t=y", Status.WARN),
        ("v=DMARC1; p=reject; sp=none", Status.WARN),
    ],
)
def test_dmarc_records(record: str, expected: Status) -> None:
    assert dmarc(record) is expected


def test_missing_and_double_dmarc() -> None:
    assert dmarc() is Status.FAIL
    assert dmarc("v=DMARC1; p=reject", "v=DMARC1; p=none") is Status.FAIL


def test_dmarc_from_a_parent_domain_uses_the_subdomain_policy() -> None:
    assert dmarc("v=DMARC1; p=reject", domain="com") is Status.PASS
    assert dmarc("v=DMARC1; p=reject; sp=none", domain="com") is Status.WARN
    assert dmarc("v=DMARC1; p=none; sp=reject", domain="com") is Status.PASS


def test_other_txt_records_are_recognised() -> None:
    assert is_spf("v=spf1 -all")
    assert not is_spf("v=spf10 -all")
    assert not is_spf("google-site-verification=abc")
    assert is_dmarc("v = DMARC1 ; p=none")
    assert not is_dmarc("v=dmarc1; p=none")
    assert not is_dmarc("v=DMARC10; p=none")
    assert not is_dmarc("p=none; v=DMARC1")
