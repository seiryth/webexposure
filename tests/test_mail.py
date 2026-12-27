import pytest

from webexposure.checks.mail import (
    MailRecords,
    check_dmarc,
    check_spf,
    is_dmarc,
    is_spf,
)
from webexposure.findings import Status


def spf(*records: str) -> Status:
    """Judge the records of example.com. Other domains have a record without mistakes."""
    found = {"_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 -all"]}
    return check_spf("example.com", found | {"example.com": list(records)}).status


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
        ("v=spf1 mx redirect=", Status.FAIL),
        ("v=spf1 192.0.2.1 -all", Status.FAIL),
    ],
)
def test_spf_records(record: str, expected: Status) -> None:
    assert spf(record) is expected


def test_missing_and_double_spf() -> None:
    assert spf() is Status.WARN
    assert spf("v=spf1 -all", "v=spf1 mx -all") is Status.FAIL


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 -all", "Uses 0 of 10"),
        ("v=spf1 a mx:example.net/24 ptr -all", "Uses 3 of 10"),
        ("v=spf1 ?a -mx ~exists:%{i}.example.com -all", "Uses 3 of 10"),
        ("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 exp=why.example -all", "Uses 0 of 10"),
        # Receivers never get to the parts after "all", nor to a redirect next to it.
        ("v=spf1 a -all mx ptr", "Uses 1 of 10"),
        ("v=spf1 redirect=gone.example -all", "Uses 0 of 10"),
        # The record behind this include can need more lookups than we can see.
        ("v=spf1 include:%{i}.example.net -all", "Uses at least 1 of 10"),
        ("v=spf1" + " a" * 10 + " -all", "Uses 10 of 10"),
        ("v=spf1" + " a" * 11 + " -all", "Needs more than 10"),
    ],
)
def test_spf_lookups(record: str, expected: str) -> None:
    assert expected in check_spf("example.com", {"example.com": [record]}).message


def test_spf_lookups_of_other_domains_count_too() -> None:
    found = {
        "example.com": ["v=spf1 mx include:a.example redirect=b.example"],
        "a.example": ["v=spf1 a:one.example a:two.example ~all"],
        "b.example": ["v=spf1 include:a.example -all"],
    }

    finding = check_spf("example.com", found)

    # 3 in the first record, 2 in a.example, 1 in b.example and a.example once more.
    assert finding.status is Status.PASS
    assert "Uses 8 of 10" in finding.message


def test_spf_loop() -> None:
    found = {
        "example.com": ["v=spf1 include:other.example -all"],
        "other.example": ["v=spf1 include:example.com -all"],
    }

    finding = check_spf("example.com", found)

    assert finding.status is Status.FAIL
    assert "Needs more than 10" in finding.message


@pytest.mark.parametrize(
    "record", ["include:other.example -all", "redirect=other.example"]
)
@pytest.mark.parametrize("records", [[], ["v=spf1 -all"] * 2, ["v=spf1 mx -al"]])
def test_spf_names_the_domain_with_the_broken_record(
    record: str, records: list[str]
) -> None:
    found = {"example.com": [f"v=spf1 {record}"], "other.example": records}

    finding = check_spf("example.com", found)

    assert finding.status is Status.FAIL
    assert "other.example" in finding.message


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 -all", Status.PASS),
        ("v=spf1 mx", Status.WARN),
        ("v=spf1 +all", Status.FAIL),
    ],
)
def test_spf_redirect(record: str, expected: Status) -> None:
    found = {
        "example.com": ["v=spf1 mx REDIRECT=Other.example."],
        "other.example": [record],
    }

    assert check_spf("example.com", found).status is expected


def test_spf_allows_everyone_before_a_redirect() -> None:
    found = {
        "example.com": ["v=spf1 ip4:0.0.0.0/0 redirect=other.example"],
        "other.example": ["v=spf1 -all"],
    }

    assert check_spf("example.com", found).status is Status.FAIL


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
