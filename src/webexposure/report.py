"""Show the findings: as text in the terminal, or as JSON for other programs."""

import errno
import json
import os
import sys
from datetime import datetime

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


def print_report(
    url: str,
    findings: list[Finding],
    browser: str | None = None,
    deep_url: str | None = None,
) -> None:
    seen_by = f" as {browser.capitalize()}" if browser else ""
    checked = f"public check of {safe_text(url)}"
    if deep_url is not None:
        if f"{url}/".startswith(f"{deep_url}/"):
            checked = f"public and deep check of {safe_text(url)}"
        else:  # the page redirects to a site that the user has no proof for
            checked += f", deep check of {safe_text(deep_url)}"
    width = max(len(f.check) for f in findings)
    counts = {s: sum(f.status is s for f in findings) for s in Status}
    lines = [
        f"\nwebexposure {__version__}: {checked}{seen_by}\n",
        *(
            f"  [{f.status.value}]  {f.check:<{width}}  {safe_text(f.message)}"
            for f in findings
        ),
        f"\n  {counts[Status.PASS]} passed, {counts[Status.WARN]} warnings, "
        f"{counts[Status.FAIL]} failed\n",
    ]
    print_text("\n".join(lines))


def json_report(
    *,
    time: datetime,
    target: str,
    final_url: str | None,
    http_status: int | None,
    browser: str | None,
    deep_url: str | None,
    error: str | None,
    findings: list[Finding],
) -> str:
    """Return the report as JSON. The README describes the format.

    Scripts depend on it, so only add new fields. Raise format_version when a field
    or the name of a check has to change.
    """
    # Text from the website is made safe here too, because tools such as jq turn JSON
    # back into plain text and print it.
    report = {
        "format_version": 1,
        "webexposure_version": __version__,
        "time": f"{time:%Y-%m-%dT%H:%M:%SZ}",
        "target": target,
        "final_url": None if final_url is None else safe_text(final_url),
        "http_status": http_status,
        "browser": browser,
        "deep_check_url": None if deep_url is None else safe_text(deep_url),
        "error": None if error is None else safe_text(error),
        "summary": {s.value: sum(f.status is s for f in findings) for s in Status},
        "findings": [
            {
                "check": f.check,
                "status": f.status.value,
                "message": safe_text(f.message),
            }
            for f in findings
        ],
    }
    return json.dumps(report, indent=2)


def print_text(text: str) -> None:
    try:
        print(text, flush=True)
    except OSError as exc:
        # A program such as `head` stops reading when it has enough lines. That is
        # fine. Windows reports it as EINVAL.
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        # Python tries to print the rest when it exits, so send that nowhere.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
