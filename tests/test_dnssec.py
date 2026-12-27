import subprocess
import sys
from base64 import b64encode
from datetime import UTC, datetime, timedelta

import dns.dnssec
import dns.name
import dns.rdata
import pytest
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.RRSIG import RRSIG

from webexposure.checks.dnssec import DnssecRecords, check_dnssec
from webexposure.findings import Finding, Status

NOW = datetime(2027, 1, 1, tzinfo=UTC)
ZONE = dns.name.from_text("example.com")


def key(name: str, algorithm: int = 13) -> DNSKEY:
    # 257 marks a key for signing the other keys. The protocol is always 3.
    content = b64encode(name.encode()).decode()
    record = dns.rdata.from_text("IN", "DNSKEY", f"257 3 {algorithm} {content}")
    assert isinstance(record, DNSKEY)
    return record


def ds(of: DNSKEY, fingerprint: int = 2) -> DS:
    digest = dns.dnssec.make_ds(ZONE, of, "SHA256").digest.hex()
    if fingerprint == 1:
        digest = digest[:40]  # SHA-1 is shorter
    text = f"{dns.dnssec.key_id(of)} {int(of.algorithm)} {fingerprint} {digest}"
    record = dns.rdata.from_text("IN", "DS", text)
    assert isinstance(record, DS)
    return record


def signature(by: DNSKEY, covers: str, days: int = 7) -> RRSIG:
    end = (NOW + timedelta(days=days)).strftime("%Y%m%d%H%M%S")
    text = (
        f"{covers} {int(by.algorithm)} 2 60 {end} 20261201000000 "
        f"{dns.dnssec.key_id(by)} example.com. AAAA"
    )
    record = dns.rdata.from_text("IN", "RRSIG", text)
    assert isinstance(record, RRSIG)
    return record


MAIN = key("main key")
OTHER = key("other key")
SIGNATURES = [signature(MAIN, "DNSKEY"), signature(OTHER, "SOA")]


def check(
    ds_records: list[DS],
    keys: list[DNSKEY],
    signatures: list[RRSIG],
    zone: str = "example.com.",
) -> Finding:
    found = DnssecRecords(zone, ds_records, keys, signatures)
    return check_dnssec("example.com", found, NOW)


def test_signed_domain() -> None:
    assert check([ds(MAIN)], [MAIN, OTHER], SIGNATURES).status is Status.PASS


def test_sha384_fingerprint() -> None:
    record = dns.dnssec.make_ds(ZONE, MAIN, "SHA384")

    assert check([record], [MAIN, OTHER], SIGNATURES).status is Status.PASS


def test_changing_to_a_new_key() -> None:
    # During a change the old and new DS record can both be there for a while.
    records = [ds(key("next key")), ds(MAIN)]

    assert check(records, [MAIN, OTHER], SIGNATURES).status is Status.PASS


def test_unsigned_domain() -> None:
    finding = check([], [], [])

    assert finding.status is Status.WARN
    assert "Not used" in finding.message


def test_keys_without_a_ds_record() -> None:
    finding = check([], [MAIN, OTHER], SIGNATURES)

    assert finding.status is Status.WARN
    assert "half set up" in finding.message


@pytest.mark.parametrize("keys", [[], [OTHER]])
def test_ds_record_of_another_key(keys: list[DNSKEY]) -> None:
    finding = check([ds(MAIN)], keys, SIGNATURES)

    assert finding.status is Status.FAIL
    assert "doesn't match" in finding.message


def test_fingerprint_belongs_to_one_zone() -> None:
    finding = check([ds(MAIN)], [MAIN, OTHER], SIGNATURES, zone="example.net.")

    assert finding.status is Status.FAIL


@pytest.mark.parametrize("record", [ds(MAIN, 1), ds(key("old key", 7))])
def test_outdated_methods(record: DS) -> None:
    finding = check([record], [MAIN, OTHER], SIGNATURES)

    assert finding.status is Status.WARN
    assert "outdated" in finding.message


def test_outdated_ds_record_next_to_a_modern_one() -> None:
    records = [ds(MAIN, 1), ds(MAIN)]

    assert check(records, [MAIN, OTHER], SIGNATURES).status is Status.PASS


def test_unknown_fingerprint() -> None:
    finding = check([ds(MAIN, 99)], [MAIN, OTHER], SIGNATURES)

    assert finding.status is Status.WARN
    assert "Could not check" in finding.message


@pytest.mark.parametrize("expired", ["DNSKEY", "SOA"])
def test_expired_signatures(expired: str) -> None:
    signatures = [
        signature(MAIN, covers, days=-1 if covers == expired else 7)
        for covers in ("DNSKEY", "SOA")
    ]

    finding = check([ds(MAIN)], [MAIN, OTHER], signatures)

    assert finding.status is Status.FAIL
    assert "expired on 2026-12-31" in finding.message


def test_one_valid_signature_is_enough() -> None:
    signatures = [*SIGNATURES, signature(MAIN, "DNSKEY", days=-1)]

    assert check([ds(MAIN)], [MAIN, OTHER], signatures).status is Status.PASS


@pytest.mark.parametrize(
    "signatures",
    [
        # Only the key that the DS record confirms may vouch for the other keys.
        [signature(OTHER, "DNSKEY"), signature(OTHER, "SOA")],
        [signature(MAIN, "DNSKEY")],
        [
            signature(MAIN, "DNSKEY"),
            signature(key("removed key"), "SOA"),
        ],
    ],
)
def test_signature_from_the_right_key_is_missing(signatures: list[RRSIG]) -> None:
    finding = check([ds(MAIN)], [MAIN, OTHER], signatures)

    assert finding.status is Status.FAIL
    assert "right key is missing" in finding.message


def test_dns_server_that_leaves_out_signatures() -> None:
    finding = check([ds(MAIN)], [MAIN, OTHER], [])

    assert finding.status is Status.WARN
    assert "Could not check" in finding.message


def test_warnings_of_other_packages_stay_out_of_the_report() -> None:
    # dns.dnssec prints warnings when the package "cryptography" is installed.
    code = "import sys, webexposure.cli; sys.exit('dns.dnssec' in sys.modules)"

    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
