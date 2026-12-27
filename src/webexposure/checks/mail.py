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
    r"|(?!redirect=$)[a-z][a-z0-9_.-]*=.*",
    re.IGNORECASE,
)

# The parts that make a receiver ask DNS for something. It stops after 10 of them,
# so that nobody can use an SPF record to keep other people's servers busy.
SPF_LOOKUP = re.compile(
    r"[+?~-]?(include|a|mx|ptr|exists)([:/].*)?|redirect=.*", re.IGNORECASE
)
MAX_SPF_LOOKUPS = 10

# The parts that point to the SPF record of another domain.
SPF_TARGET = re.compile(r"([+?~-]?include:|redirect=)(.+)", re.IGNORECASE)

# These allow every server in the world: "+all", "all" and "ip4:0.0.0.0/0".
SPF_ANYONE = re.compile(r"\+?(all|(a|mx|ip4|ip6)([:/].*)?/0)", re.IGNORECASE)

DMARC_VERSION = re.compile(r"v\s*=\s*DMARC1\s*(;|$)")


@dataclass(frozen=True)
class MailRecords:
    """The DMARC records that were found, and the domain they belong to.

    That can be a parent of the domain we asked for, because DMARC also works for
    subdomains.
    """

    domain: str
    records: list[str]


def is_spf(text: str) -> bool:
    """Say whether a TXT record is an SPF record. Domains use TXT for other things too."""
    return text.lower() == "v=spf1" or text.lower().startswith("v=spf1 ")


def is_dmarc(text: str) -> bool:
    return bool(DMARC_VERSION.match(text))


def spf_terms(record: str) -> list[str]:
    """Return the parts of an SPF record that receivers use.

    They stop at "all", which decides about every server that isn't listed. A
    "redirect=" is ignored next to it, also when it comes first.
    """
    terms = record.split()[1:]
    for position, term in enumerate(terms):
        if re.fullmatch(r"[+?~-]?all", term, re.IGNORECASE):
            used = terms[: position + 1]
            return [t for t in used if not t.lower().startswith("redirect=")]
    return terms


def spf_target(term: str) -> str | None:
    """Return the domain that an "include:" or "redirect=" points to.

    A "%" is filled in with details of each email. We don't have those, so we can't
    look up such a domain.
    """
    match = SPF_TARGET.fullmatch(term)
    if not match or "%" in match[2]:
        return None
    return match[2].lower().rstrip(".")


def spf_targets(record: str) -> list[str]:
    """Return the domains whose SPF records also count for this record."""
    targets = [spf_target(term) for term in spf_terms(record)]
    return [target for target in targets if target is not None]


def dmarc_tags(record: str) -> dict[str, str]:
    """Split "v=DMARC1; p=reject" into its tags, all in lower case."""
    tags = {}
    for part in record.split(";"):
        name, _, value = part.partition("=")
        tags[name.strip().lower()] = value.strip().lower()
    return tags


def check_spf(domain: str, found: dict[str, list[str]]) -> Finding:
    """Check who may send email for a domain.

    `found` holds the SPF records of the domain itself and of the domains that its
    record points to.
    """
    name = "SPF"
    if not found[domain]:
        return Finding(
            name,
            Status.WARN,
            f"Missing for {domain}. Receivers can't tell which servers may send "
            "its email.",
        )

    # One mistake in any of the records makes the whole answer useless, so look at
    # all of them. A loop between records ends when it reaches the lookup limit.
    lookups = 0
    complete = True
    waiting = [domain]
    while waiting:
        current = waiting.pop(0)
        problem = _spf_problem(domain, current, found[current])
        if problem:
            return Finding(name, Status.FAIL, problem)
        record = found[current][0]
        terms = spf_terms(record)
        lookups += sum(bool(SPF_LOOKUP.fullmatch(term)) for term in terms)
        if lookups > MAX_SPF_LOOKUPS:
            loop = _spf_loop(found)
            if loop is not None:
                return Finding(
                    name,
                    Status.FAIL,
                    f"The record for {_spf_owner(domain, loop)} leads back to itself. "
                    f"Receivers stop after {MAX_SPF_LOOKUPS} DNS lookups, so servers "
                    "listed later don't count. Remove the part that points back.",
                )
            return Finding(
                name,
                Status.FAIL,
                f"Needs more than {MAX_SPF_LOOKUPS} DNS lookups for {domain}. "
                "Receivers stop there, so servers listed later don't count. Remove "
                "services that no longer send email.",
            )
        targets = spf_targets(record)
        waiting += targets
        if len(targets) < sum(bool(SPF_TARGET.fullmatch(term)) for term in terms):
            complete = False

    return _spf_verdict(domain, found, lookups, complete)


def _spf_owner(domain: str, current: str) -> str:
    """Name the domain whose record has to be fixed."""
    return domain if current == domain else f"{quote(current)} (used by {domain})"


def _spf_loop(found: dict[str, list[str]]) -> str | None:
    """Return the first domain whose record leads back to itself, if there is one."""
    for start in found:
        seen: set[str] = set()
        waiting = [start]
        while waiting:
            records = found.get(waiting.pop(), [])
            targets = set(spf_targets(records[0])) if len(records) == 1 else set()
            if start in targets:
                return start
            waiting += targets - seen
            seen |= targets
    return None


def _spf_problem(domain: str, current: str, records: list[str]) -> str | None:
    """Say why receivers can't use the SPF records of one domain, if they can't."""
    owner = _spf_owner(domain, current)
    if not records:
        return (
            f"The record for {domain} uses '{quote(current)}', which has no SPF "
            "record. Receivers can't use it."
        )
    if len(records) > 1:
        return (
            f"{owner} has {len(records)} records. Receivers only accept one, so none "
            "of them work."
        )
    terms = records[0].split()[1:]
    for term in terms:
        if not SPF_TERM.fullmatch(term):
            return (
                f"The record for {owner} has a mistake: '{quote(term)}'. Receivers "
                "can't use it."
            )
    for modifier in ("redirect=", "exp="):
        if sum(term.lower().startswith(modifier) for term in terms) > 1:
            return (
                f"The record for {owner} has more than one '{modifier}'. Receivers "
                "can't use it."
            )
    return None


def _spf_open_domain(current: str, found: dict[str, list[str]]) -> str | None:
    """Return the domain whose record allows every server, if there is one.

    That can be the record itself or one that it points to. An include with "-", "~"
    or "?" in front doesn't allow the servers it lists, so it doesn't count.

    Only call this when the lookup limit isn't reached, because then there is no loop.
    """
    for term in spf_terms(found[current][0]):
        if SPF_ANYONE.fullmatch(term):
            return current
        target = spf_target(term)
        if target is not None and term[0] not in "-~?":
            open_domain = _spf_open_domain(target, found)
            if open_domain is not None:
                return open_domain
    return None


def _spf_verdict(
    domain: str, found: dict[str, list[str]], lookups: int, complete: bool
) -> Finding:
    """Judge records without mistakes by what they say about unlisted servers."""
    name = "SPF"
    open_domain = _spf_open_domain(domain, found)
    if open_domain is not None:
        message = f"Every server in the world may send email for {domain}."
        if open_domain != domain:
            message += f" The record it uses from {quote(open_domain)} allows that."
        return Finding(name, Status.FAIL, message)

    # A redirect means that the other record decides about unlisted servers.
    current = domain
    while True:
        terms = spf_terms(found[current][0])
        redirects = [term for term in terms if term.lower().startswith("redirect=")]
        if not redirects:
            break
        target = spf_target(redirects[0])
        if target is None:
            return Finding(
                name,
                Status.WARN,
                f"Could not check: the record for {domain} uses a redirect that "
                "webexposure can't follow.",
            )
        current = target

    if terms and terms[-1].lower() in ("-all", "~all"):
        used = f"{lookups}" if complete else f"at least {lookups}"
        return Finding(
            name,
            Status.PASS,
            f"Only listed servers may send email for {domain}. Uses {used} of "
            f"{MAX_SPF_LOOKUPS} DNS lookups.",
        )
    return Finding(
        name,
        Status.WARN,
        f"The record for {_spf_owner(domain, current)} doesn't say what to do with "
        "servers that aren't listed. It should end with '~all' or '-all'.",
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
