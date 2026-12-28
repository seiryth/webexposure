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
        ("v=spf1 redirect=_spf.example.net redirect=_spf.example.net", Status.FAIL),
        ("v=spf1 -all exp=a.example.com EXP=b.example.com", Status.FAIL),
        # Receivers look for mistakes in the whole record, also after "all".
        ("v=spf1 -all redirect=a.example.com redirect=b.example.com", Status.FAIL),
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


@pytest.mark.parametrize(
    ("first", "second", "owner"),
    [
        ("include:example.com -all", "-all", "example.com"),
        ("include:other.example -all", "include:example.com -all", "example.com"),
        ("redirect=other.example", "redirect=example.com", "example.com"),
        ("include:other.example -all", "include:other.example -all", "other.example"),
    ],
)
def test_spf_loop(first: str, second: str, owner: str) -> None:
    found = {
        "example.com": [f"v=spf1 {first}"],
        "other.example": [f"v=spf1 {second}"],
    }

    finding = check_spf("example.com", found)

    assert finding.status is Status.FAIL
    assert f"The record for {owner}" in finding.message.replace("'", "")
    assert "leads back to itself" in finding.message


def test_spf_uses_the_same_record_twice_without_a_loop() -> None:
    found = {
        "example.com": ["v=spf1 include:a.example include:a.example" + " a" * 9],
        "a.example": ["v=spf1 -all"],
    }

    assert "Needs more than 10" in check_spf("example.com", found).message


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


@pytest.mark.parametrize(
    ("record", "included", "expected"),
    [
        ("include:a.example -all", "+all", Status.FAIL),
        ("+include:a.example -all", "ip4:0.0.0.0/0 -all", Status.FAIL),
        ("include:a.example redirect=%{d}.example.net", "+all", Status.FAIL),
        ("include:a.example -all", "include:b.example -all", Status.FAIL),
        ("include:a.example -all", "redirect=b.example", Status.FAIL),
        ("redirect=a.example", "include:b.example -all", Status.FAIL),
        # These don't allow the servers that the other record lists.
        ("-include:a.example ~all", "+all", Status.PASS),
        ("~include:a.example -all", "+all", Status.PASS),
        ("include:a.example -all", "?include:b.example -all", Status.PASS),
        # Receivers never get to this include.
        ("-all include:a.example", "+all", Status.PASS),
        # Only the "all" of the first record decides about servers that aren't listed.
        ("include:a.example -all", "?all", Status.PASS),
    ],
)
def test_spf_other_record_allows_everyone(
    record: str, included: str, expected: Status
) -> None:
    found = {
        "example.com": [f"v=spf1 {record}"],
        "a.example": [f"v=spf1 {included}"],
        "b.example": ["v=spf1 +all"],
    }

    assert check_spf("example.com", found).status is expected


def test_spf_names_the_record_that_allows_everyone() -> None:
    found = {
        "example.com": ["v=spf1 include:a.example -all"],
        "a.example": ["v=spf1 +all"],
    }

    message = check_spf("example.com", found).message
    assert message.startswith(
        "Every server in the world may send email for example.com"
    )
    assert "from a.example" in message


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


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=reject", "is rejected"),
        ("v=DMARC1; p=quarantine", "is treated as suspicious"),
        ("v=DMARC1; p=none", "Only monitors example.com."),
        ("v=DMARC1; p=reject; t=y", "In test mode for example.com (t=y)"),
        ("v=DMARC1; p=reject; sp=none", "not its subdomains (sp=none)"),
    ],
)
def test_dmarc_says_what_happens(record: str, expected: str) -> None:
    finding = check_dmarc("example.com", MailRecords("example.com", [record]))

    assert expected in finding.message


def test_missing_and_double_records_are_explained() -> None:
    nothing = MailRecords("example.com", [])
    double = MailRecords("example.com", ["v=DMARC1; p=reject"] * 2)

    assert "Missing for" in check_spf("example.com", {"example.com": []}).message
    assert "Missing for" in check_dmarc("example.com", nothing).message
    assert "has 2 records" in check_dmarc("example.com", double).message


def test_other_txt_records_are_recognised() -> None:
    assert is_spf("v=spf1 -all")
    assert is_spf("V=SPF1")
    assert not is_spf("v=spf10 -all")
    assert not is_spf("google-site-verification=abc")
    assert is_dmarc("v = DMARC1 ; p=none")
    assert not is_dmarc("v=dmarc1; p=none")
    assert not is_dmarc("v=DMARC10; p=none")
    assert not is_dmarc("p=none; v=DMARC1")
