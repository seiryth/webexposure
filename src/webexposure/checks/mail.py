"""Check whether others can send email that seems to come from a domain.

Two DNS records protect against that. SPF lists the servers that may send email for
the domain. DMARC tells the receiver what to do with email that fails the test.

Like headers.py, these checks are pure. network.py looks up the records.
SPF is defined in RFC 7208 and DMARC in RFC 9989.
"""

import re
from dataclasses import dataclass

from webexposure.findings import Finding, Status, quote

# Every part that an SPF record may contain. Receivers reject a record with anything
# else in it, such as "include spf.example.com" with a space instead of a colon.
SPF_TERM = re.compile(
    r"[+?~-]?(all|(a|mx)([:/].+)?|ptr(:.+)?|(include|exists|ip4|ip6):.+)"
    r"|[a-z][a-z0-9_.-]*=.*",
    re.IGNORECASE,
)

# These allow every server in the world: "+all", "all" and "ip4:0.0.0.0/0".
SPF_ANYONE = re.compile(r"\+?(all|(a|mx|ip4|ip6)([:/].*)?/0)", re.IGNORECASE)

DMARC_VERSION = re.compile(r"v\s*=\s*DMARC1\s*(;|$)")


@dataclass(frozen=True)
class MailRecords:
    """The SPF or DMARC records that were found, and the domain they belong to.

    That can be another domain than the one we asked for: SPF can redirect to
    another domain, and DMARC also works for subdomains.
    """

    domain: str
    records: list[str]


def is_spf(text: str) -> bool:
    """Say whether a TXT record is an SPF record. Domains use TXT for other things too."""
    return text.lower() == "v=spf1" or text.lower().startswith("v=spf1 ")


def is_dmarc(text: str) -> bool:
    return bool(DMARC_VERSION.match(text))


def spf_redirect(record: str) -> str | None:
    """Return the domain that a record hands over to with "redirect=", if any."""
    terms = record.split()[1:]
    if _spf_all(terms):
        return None  # "redirect=" is ignored next to "all"
    for term in terms:
        name, _, domain = term.partition("=")
        if name.lower() == "redirect":
            return domain
    return None


def _spf_all(terms: list[str]) -> str | None:
    """Return the "all" part, which decides about every server that isn't listed."""
    for term in terms:
        if re.fullmatch(r"[+?~-]?all", term, re.IGNORECASE):
            return term.lower()
    return None


def dmarc_tags(record: str) -> dict[str, str]:
    """Split "v=DMARC1; p=reject" into its tags, all in lower case."""
    tags = {}
    for part in record.split(";"):
        name, _, value = part.partition("=")
        tags[name.strip().lower()] = value.strip().lower()
    return tags


def check_spf(domain: str, found: MailRecords) -> Finding:
    """Check who may send email for a domain."""
    name = "SPF"
    if not found.records:
        if found.domain != domain:
            return Finding(
                name,
                Status.FAIL,
                f"The record of {domain} redirects to '{quote(found.domain)}', which "
                "has no SPF record. Receivers can't use it.",
            )
        return Finding(
            name,
            Status.WARN,
            f"Missing for {domain}. Receivers can't tell which servers may send "
            "its email.",
        )

    # After a redirect, name the domain where the owner has to fix the record.
    owner = domain
    if found.domain != domain:
        owner = f"{quote(found.domain)} (used by {domain})"
    if len(found.records) > 1:
        return Finding(
            name,
            Status.FAIL,
            f"{owner} has {len(found.records)} records. Receivers only accept one, "
            "so none of them work.",
        )

    terms = found.records[0].split()[1:]
    unknown = [term for term in terms if not SPF_TERM.fullmatch(term)]
    if unknown:
        return Finding(
            name,
            Status.FAIL,
            f"The record for {owner} has a mistake: '{quote(unknown[0])}'. "
            "Receivers can't use it.",
        )

    rest = _spf_all(terms)
    if rest:
        terms = terms[: [term.lower() for term in terms].index(rest) + 1]
    if any(SPF_ANYONE.fullmatch(term) for term in terms):
        return Finding(
            name,
            Status.FAIL,
            f"Every server in the world may send email for {domain}.",
        )
    if rest in ("-all", "~all"):
        return Finding(
            name, Status.PASS, f"Only listed servers may send email for {domain}."
        )
    if spf_redirect(found.records[0]):
        return Finding(
            name,
            Status.WARN,
            f"Could not check: the record for {owner} uses a redirect that "
            "webexposure can't follow.",
        )
    return Finding(
        name,
        Status.WARN,
        f"The record for {owner} doesn't say what to do with servers that aren't "
        "listed. It should end with '~all' or '-all'.",
    )


def check_dmarc(domain: str, found: MailRecords) -> Finding:
    """Check what receivers do with email that only pretends to be from a domain."""
    name = "DMARC"
    if not found.records:
        return Finding(
            name,
            Status.FAIL,
            f"Missing for {domain}. Others can send email that seems to come from it.",
        )
    if len(found.records) > 1:
        return Finding(
            name,
            Status.FAIL,
            f"{domain} has {len(found.records)} records. Receivers only accept one, "
            "so none of them work.",
        )

    tags = dmarc_tags(found.records[0])
    policy = tags.get("p", "")
    subdomain_policy = tags.get("sp", policy)
    if found.domain != domain:
        policy = subdomain_policy  # the record belongs to a parent domain

    if policy not in ("quarantine", "reject"):
        return Finding(
            name,
            Status.WARN,
            f"Only monitors {domain}. Email that pretends to come from it is still "
            "delivered. Use p=quarantine or p=reject when all your own email passes.",
        )
    if tags.get("t") == "y":
        return Finding(
            name,
            Status.WARN,
            f"In test mode for {domain} (t=y), so the policy isn't fully used yet.",
        )
    if subdomain_policy not in ("quarantine", "reject"):
        return Finding(
            name,
            Status.WARN,
            f"Protects {domain}, but not its subdomains "
            f"(sp={quote(subdomain_policy)}).",
        )
    action = "rejected" if policy == "reject" else "treated as suspicious"
    return Finding(
        name, Status.PASS, f"Email that pretends to come from {domain} is {action}."
    )
