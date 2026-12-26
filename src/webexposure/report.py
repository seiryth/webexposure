"""Print the findings in the terminal."""

import errno
import os
import sys

from webexposure import __version__
from webexposure.findings import Finding, Status


def safe_text(text: str) -> str:
    """Make text from a website safe to print in a terminal.

    A header can contain invisible control codes that clear the screen, change
    colours or reverse text. They are shown as plain text instead, e.g. "\\x1b".
    """
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def print_report(url: str, findings: list[Finding], browser: str | None = None) -> None:
    seen_by = f" as {browser.capitalize()}" if browser else ""
    width = max(len(f.check) for f in findings)
    counts = {s: sum(f.status is s for f in findings) for s in Status}
    lines = [
        f"\nwebexposure {__version__}: public check of {safe_text(url)}{seen_by}\n",
        *(
            f"  [{f.status.value}]  {f.check:<{width}}  {safe_text(f.message)}"
            for f in findings
        ),
        f"\n  {counts[Status.PASS]} passed, {counts[Status.WARN]} warnings, "
        f"{counts[Status.FAIL]} failed\n",
    ]
    try:
        print("\n".join(lines), flush=True)
    except OSError as exc:
        # A program such as `head` stops reading when it has enough lines. That is
        # fine. Windows reports it as EINVAL.
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        # Python tries to print the rest when it exits, so send that nowhere.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
