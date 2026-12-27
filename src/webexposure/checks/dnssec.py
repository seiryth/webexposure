"""Check whether the DNS answers for a domain are protected against forgery.

DNSSEC signs them. The domain publishes its public keys (DNSKEY), and the zone above
it, such as "com", publishes a fingerprint of the right key (DS). Resolvers that check
signatures refuse all answers for a domain when the two don't fit together.

Like headers.py, this check is pure. network.py looks up the records.
DNSSEC is explained in RFC 9364.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

import dns.name
from dns.rdatatype import RdataType
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.RRSIG import RRSIG

from webexposure.findings import Finding, Status

# Methods that must no longer be used for new signatures (RFC 9904 and 9905). Most
# are based on SHA-1 or MD5. The numbers are from the lists that IANA keeps.
OLD_ALGORITHMS = {1, 3, 5, 6, 7, 12}
OLD_FINGERPRINTS = {1, 3}
# The fingerprints that we can compare.
KNOWN_FINGERPRINTS = {2: hashlib.sha256, 4: hashlib.sha384}


# dnspython has both functions below in dns.dnssec. That module loads the package
# "cryptography" when it is installed, and then prints warnings about old methods.


def key_tag(key: DNSKEY) -> int:
    """Return the number that other records use for a key (RFC 4034, appendix B)."""
    data = key.to_wire() or b""
    total = sum(data[::2]) * 256 + sum(data[1::2])
    return (total + (total >> 16)) & 0xFFFF


def matches(zone: dns.name.Name, ds: DS, key: DNSKEY) -> bool:
    """Say whether a DS record belongs to a key (RFC 4034, section 5.1.4)."""
    if (ds.key_tag, ds.algorithm) != (key_tag(key), key.algorithm):
        return False
    data = (zone.canonicalize().to_wire() or b"") + (key.to_wire() or b"")
    digest = KNOWN_FINGERPRINTS[ds.digest_type](data).digest()
    return bool(digest == ds.digest)


@dataclass(frozen=True)
class DnssecRecords:
    """The DNSSEC records that were found, and the zone they belong to.

    That is usually the domain itself. Some countries, such as Germany, can keep a
    small domain in their own zone, and then the records of that zone protect it.
    """

    zone: str
    ds: list[DS]
    keys: list[DNSKEY]
    signatures: list[RRSIG]  # of the keys and of the zone's own SOA record


def check_dnssec(domain: str, found: DnssecRecords, now: datetime) -> Finding:
    """Check that DNSSEC is used, and that it isn't broken.

    This compares fingerprints and dates. It doesn't verify the signatures
    themselves, because that needs a large extra package.
    """
    name = "DNSSEC"
    if not found.ds and not found.keys:
        return Finding(
            name,
            Status.WARN,
            f"Not used for {domain}. Nobody can tell when a DNS answer is forged to "
            "send visitors or email to another server.",
        )
    if not found.ds:
        return Finding(
            name,
            Status.WARN,
            f"Only half set up for {domain}. It has keys, but no DS record that "
            "confirms them, so signatures aren't checked. Add the DS record where "
            "you registered the domain.",
        )

    usable = [
        ds
        for ds in found.ds
        if ds.digest_type in KNOWN_FINGERPRINTS and ds.algorithm not in OLD_ALGORITHMS
    ]
    if not usable:
        if any(
            ds.digest_type in OLD_FINGERPRINTS or ds.algorithm in OLD_ALGORITHMS
            for ds in found.ds
        ):
            return Finding(
                name,
                Status.WARN,
                f"Uses an outdated method for {domain}, which not every resolver "
                "accepts any more. Change to algorithm 13 with a SHA-256 DS record.",
            )
        return Finding(
            name,
            Status.WARN,
            f"Could not check: {domain} uses a method that webexposure doesn't know.",
        )

    zone = dns.name.from_text(found.zone)
    confirmed = [
        key for key in found.keys if any(matches(zone, ds, key) for ds in usable)
    ]
    if not confirmed:
        return Finding(
            name,
            Status.FAIL,
            f"Broken for {domain}: the DS record doesn't match any of its keys. Many "
            "visitors can't reach the site. Correct or remove the DS record where "
            "you registered the domain.",
        )
    if not found.signatures:
        return Finding(
            name,
            Status.WARN,
            f"Could not check the signatures of {domain}, because your DNS server "
            "leaves them out.",
        )

    # The confirmed key signs the list of keys, and any key in it signs the rest.
    problem = _signature_problem(
        [s for s in found.signatures if s.type_covered == RdataType.DNSKEY],
        confirmed,
        now,
    ) or _signature_problem(
        [s for s in found.signatures if s.type_covered == RdataType.SOA],
        found.keys,
        now,
    )
    if problem:
        return Finding(
            name,
            Status.FAIL,
            f"Broken for {domain}: {problem}. Many visitors can't reach the site. "
            "Ask your DNS provider to sign the domain again.",
        )
    return Finding(
        name,
        Status.PASS,
        f"DNS answers for {domain} are signed, so forged ones can be refused.",
    )


def _signature_problem(
    signatures: list[RRSIG], keys: list[DNSKEY], now: datetime
) -> str | None:
    """Say why none of the signatures work with these keys, if none of them do."""
    ids = {(key_tag(key), key.algorithm) for key in keys}
    end_times = [s.expiration for s in signatures if (s.key_tag, s.algorithm) in ids]
    if not end_times:
        return "a signature from the right key is missing"
    if max(end_times) < now.timestamp():
        date = datetime.fromtimestamp(max(end_times), UTC).date()
        return f"its signatures expired on {date}"
    return None
