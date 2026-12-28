"""The result type that every check returns, and helpers to write its message."""

from dataclasses import dataclass
from enum import Enum


class Status(Enum):
    PASS = "PASS"  # configured correctly  # noqa: S105 (not a password)
    WARN = "WARN"  # works, but could be better or leaks information
    FAIL = "FAIL"  # missing or wrong in a way that matters


@dataclass(frozen=True)
class Finding:
    check: str  # what was checked, e.g. "Strict-Transport-Security"
    status: Status
    message: str  # plain-language explanation for the website owner


def quote(value: str, max_length: int = 100) -> str:
    """Shorten text from a website to repeat it in a message.

    Without this, a site could use a very long value, or many spaces, to push the
    rest of the report away or to make text look like a separate line in it.
    """
    value = " ".join(value.split())
    if len(value) > max_length:
        value = value[:max_length] + "..."
    return value


def short(text: object) -> str:
    """Shorten an address or error message, which can contain text from the site."""
    return quote(str(text), 200)
