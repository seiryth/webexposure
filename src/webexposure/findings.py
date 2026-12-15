"""The result type that every check returns."""

from dataclasses import dataclass
from enum import Enum


class Status(Enum):
    PASS = "PASS"  # configured correctly
    WARN = "WARN"  # works, but could be better or leaks information
    FAIL = "FAIL"  # missing or wrong in a way that matters


@dataclass(frozen=True)
class Finding:
    check: str  # what was checked, e.g. "Strict-Transport-Security"
    status: Status
    message: str  # plain-language explanation for the website owner
